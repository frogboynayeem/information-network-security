"""Hardened OpenAI-compatible AI Privacy Proxy HTTP reverse proxy server.

Security hardening:
- Bearer-token client authentication with principal-bound session isolation.
- Dedicated audit-token authorization protecting GET /audit/recent.
- Request body size cap (default 256 KB -> HTTP 413 Payload Too Large).
- Recursive sanitization & restoration of string content, OpenAI text-part arrays, and
  tool_calls function.arguments; fails closed (HTTP 400) on unsupported payload structures.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from .audit import AuditRecord, PocketBaseAuditLogger, utc_now_iso
from .detector import EntityDetector
from .tokenizer import PrivacySessionVault

_ALLOWED_MESSAGE_KEYS = {"role", "content", "name", "tool_calls", "tool_call_id"}


class UnsupportedPayloadError(ValueError):
    """Raised when a request contains an unsupported structure that cannot be safely inspected."""


class ProxyEngine:
    """Core request pipeline shared by the HTTP server and automated test harnesses."""

    def __init__(
        self,
        vault: PrivacySessionVault,
        audit_logger: PocketBaseAuditLogger,
        upstream_url: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        mock_upstream: bool = True,
    ) -> None:
        self.vault = vault
        self.audit_logger = audit_logger
        self.upstream_url = upstream_url
        self.upstream_api_key = upstream_api_key
        self.mock_upstream = mock_upstream

    def _tokenize_str(
        self,
        sid: str,
        principal_id: str,
        text: str,
        counts: Dict[str, int],
        digests: List[str],
    ) -> Tuple[str, int]:
        res = self.vault.tokenize(sid, text, principal_id=principal_id)
        for k, v in res.entity_type_counts.items():
            counts[k] = counts.get(k, 0) + v
        digests.extend(res.entity_hmac_digests)
        return res.sanitized_text, res.entities_count

    def _sanitize_message(
        self,
        msg: Any,
        sid: str,
        principal_id: str,
        counts: Dict[str, int],
        digests: List[str],
    ) -> Tuple[Dict[str, Any], int]:
        if not isinstance(msg, dict):
            raise UnsupportedPayloadError("Each item in 'messages' must be a JSON object.")
        unknown_keys = set(msg.keys()) - _ALLOWED_MESSAGE_KEYS
        if unknown_keys:
            raise UnsupportedPayloadError(f"Unsupported message fields: {sorted(unknown_keys)}")

        msg_copy = dict(msg)
        detected = 0

        content = msg_copy.get("content")
        if isinstance(content, str):
            sanitized, n = self._tokenize_str(sid, principal_id, content, counts, digests)
            msg_copy["content"] = sanitized
            detected += n
        elif isinstance(content, list):
            new_parts = []
            for part in content:
                if not isinstance(part, dict) or part.get("type") != "text" or not isinstance(part.get("text"), str):
                    raise UnsupportedPayloadError(
                        "Structured 'content' lists only support {'type': 'text', 'text': str} parts; "
                        "binary/image or unknown parts are rejected fail-closed."
                    )
                sanitized, n = self._tokenize_str(sid, principal_id, part["text"], counts, digests)
                new_part = dict(part)
                new_part["text"] = sanitized
                new_parts.append(new_part)
                detected += n
            msg_copy["content"] = new_parts
        elif content is not None:
            raise UnsupportedPayloadError("Message 'content' must be a string, list of text parts, or null.")

        if "tool_calls" in msg_copy and msg_copy["tool_calls"] is not None:
            if not isinstance(msg_copy["tool_calls"], list):
                raise UnsupportedPayloadError("'tool_calls' must be a list.")
            new_calls = []
            for call in msg_copy["tool_calls"]:
                if not isinstance(call, dict) or not isinstance(call.get("function"), dict):
                    raise UnsupportedPayloadError("Invalid 'tool_calls' entry.")
                call_copy = dict(call)
                fn_copy = dict(call["function"])
                args_val = fn_copy.get("arguments")
                if isinstance(args_val, str):
                    sanitized, n = self._tokenize_str(sid, principal_id, args_val, counts, digests)
                    fn_copy["arguments"] = sanitized
                    detected += n
                elif args_val is not None:
                    raise UnsupportedPayloadError("'tool_calls[].function.arguments' must be a JSON string.")
                call_copy["function"] = fn_copy
                new_calls.append(call_copy)
            msg_copy["tool_calls"] = new_calls

        return msg_copy, detected

    def _restore_response_message(self, msg: Dict[str, Any], sid: str, principal_id: str) -> int:
        restored = 0
        if isinstance(msg.get("content"), str):
            text, count = self.vault.detokenize(sid, msg["content"], principal_id=principal_id)
            msg["content"] = text
            restored += count
        if isinstance(msg.get("tool_calls"), list):
            for call in msg["tool_calls"]:
                fn = call.get("function") if isinstance(call, dict) else None
                if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                    args_restored, count = self.vault.detokenize(sid, fn["arguments"], principal_id=principal_id)
                    fn["arguments"] = args_restored
                    restored += count
        return restored

    def process_chat_completion(
        self,
        payload: Dict[str, Any],
        session_id: Optional[str] = None,
        principal_id: str = "default",
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        if payload.get("stream") is True:
            raise UnsupportedPayloadError("Streaming ('stream': true) is not supported; disable streaming.")

        req_id = f"req_{uuid.uuid4().hex[:12]}"
        sid = session_id or f"sess_{secrets.token_hex(8)}"
        model = str(payload.get("model", "gpt-4o-mini"))
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages:
            raise ValueError("Request payload must include a non-empty 'messages' list.")

        t0 = time.perf_counter()
        sanitized_messages: List[Dict[str, Any]] = []
        total_detected = 0
        merged_counts: Dict[str, int] = {}
        all_digests: List[str] = []

        for msg in messages:
            s_msg, n = self._sanitize_message(msg, sid, principal_id, merged_counts, all_digests)
            sanitized_messages.append(s_msg)
            total_detected += n
        t_tok_ms = (time.perf_counter() - t0) * 1000.0

        outbound_payload = dict(payload)
        outbound_payload["messages"] = sanitized_messages
        sanitized_hash = hashlib.sha256(
            json.dumps(sanitized_messages, sort_keys=True).encode("utf-8")
        ).hexdigest()

        t1 = time.perf_counter()
        upstream_resp = self._call_upstream(outbound_payload)
        t_up_ms = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        total_restored = 0
        for choice in upstream_resp.get("choices", []):
            msg = choice.get("message")
            if isinstance(msg, dict):
                total_restored += self._restore_response_message(msg, sid, principal_id)
        t_detok_ms = (time.perf_counter() - t2) * 1000.0

        backend = self.audit_logger.log(
            AuditRecord(
                request_id=req_id,
                session_id=sid,
                principal_id=principal_id,
                timestamp_utc=utc_now_iso(),
                upstream_model=model,
                entities_detected=total_detected,
                entities_restored=total_restored,
                entity_type_counts=merged_counts,
                entity_hmac_digests=all_digests,
                sanitized_prompt_sha256=sanitized_hash,
                latency_tokenize_ms=round(t_tok_ms, 3),
                latency_upstream_ms=round(t_up_ms, 3),
                latency_detokenize_ms=round(t_detok_ms, 3),
                status="ok",
                backend="pocketbase",
            )
        )

        headers = {
            "X-Privacy-Proxy-Request-Id": req_id,
            "X-Privacy-Proxy-Session-Id": sid,
            "X-Privacy-Proxy-Principal": principal_id,
            "X-Privacy-Proxy-Entities-Masked": str(total_detected),
            "X-Privacy-Proxy-Entities-Restored": str(total_restored),
            "X-Privacy-Proxy-Audit-Backend": backend,
            "X-Privacy-Proxy-Tokenize-Ms": f"{t_tok_ms + t_detok_ms:.3f}",
        }
        return upstream_resp, headers

    def _call_upstream(self, outbound_payload: Dict[str, Any]) -> Dict[str, Any]:
        if self.mock_upstream or not self.upstream_url:
            last_user = ""
            last_tool_calls = None
            for m in reversed(outbound_payload.get("messages", [])):
                if m.get("tool_calls"):
                    last_tool_calls = m["tool_calls"]
                if m.get("role") == "user":
                    content = m.get("content", "")
                    if isinstance(content, list):
                        last_user = " ".join(p.get("text", "") for p in content if isinstance(p, dict))
                    else:
                        last_user = str(content)
                    break
            reply = f"Acknowledged sanitized request. Summary of received prompt: {last_user}"
            resp_msg: Dict[str, Any] = {"role": "assistant", "content": reply}
            if last_tool_calls is not None:
                resp_msg["tool_calls"] = json.loads(json.dumps(last_tool_calls))
            return {
                "id": f"chatcmpl-{uuid.uuid4().hex[:10]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": outbound_payload.get("model", "mock-llm"),
                "choices": [{"index": 0, "message": resp_msg, "finish_reason": "stop"}],
                "proxy_debug_upstream_saw": last_user,
                "proxy_debug_upstream_messages": outbound_payload.get("messages", []),
            }

        body = json.dumps(outbound_payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.upstream_api_key:
            headers["Authorization"] = f"Bearer {self.upstream_api_key}"
        req = urllib.request.Request(self.upstream_url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            return json.loads(resp.read().decode("utf-8"))


def _extract_bearer(auth_header: Optional[str]) -> Optional[str]:
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    return auth_header[7:].strip() or None


def make_handler(
    engine: ProxyEngine,
    client_tokens: Dict[str, str],
    audit_token: str,
    max_body_bytes: int = 256 * 1024,
):
    class PrivacyProxyHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, body: Dict[str, Any], extra_headers: Optional[Dict[str, str]] = None) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _authenticate_client(self) -> Optional[str]:
            token = _extract_bearer(self.headers.get("Authorization"))
            if not token:
                return None
            for expected_tok, principal in client_tokens.items():
                if hmac.compare_digest(token, expected_tok):
                    return principal
            return None

        def _authenticate_audit(self) -> bool:
            token = _extract_bearer(self.headers.get("Authorization"))
            return bool(token and hmac.compare_digest(token, audit_token))

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "active_sessions": engine.vault.active_session_count(),
                        "mock_upstream": engine.mock_upstream,
                        "pocketbase_configured": bool(engine.audit_logger.pocketbase_url),
                    },
                )
            elif self.path.startswith("/audit/recent"):
                if not self._authenticate_audit():
                    self._send_json(403, {"error": "Forbidden: valid audit bearer token required."})
                    return
                self._send_json(200, {"records": engine.audit_logger.recent(limit=20)})
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            if self.path != "/v1/chat/completions":
                self._send_json(404, {"error": "Endpoint not found"})
                return
            principal = self._authenticate_client()
            if principal is None:
                self._send_json(401, {"error": "Unauthorized: valid client bearer token required."})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length header."})
                return
            if length <= 0:
                self._send_json(400, {"error": "Empty request body."})
                return
            if length > max_body_bytes:
                self._send_json(413, {"error": f"Payload exceeds limit of {max_body_bytes} bytes."})
                return

            raw_body = self.rfile.read(length)
            try:
                payload = json.loads(raw_body.decode("utf-8"))
                sid = self.headers.get("X-Session-Id")
                resp_body, headers = engine.process_chat_completion(payload, session_id=sid, principal_id=principal)
                self._send_json(200, resp_body, headers)
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
            except urllib.error.URLError as exc:
                self._send_json(502, {"error": f"Upstream error: {exc}"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return PrivacyProxyHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    upstream_url: Optional[str] = None,
    pocketbase_url: Optional[str] = None,
    mock_upstream: bool = True,
    sqlite_path: str = "audit_fallback.db",
    client_tokens: Optional[Dict[str, str]] = None,
    audit_token: Optional[str] = None,
    max_body_bytes: int = 256 * 1024,
    custom_terms: Tuple[str, ...] = (),
) -> ThreadingHTTPServer:
    resolved_clients = client_tokens or {
        os.environ.get("PROXY_CLIENT_TOKEN", "dev-client-token"): "default-client"
    }
    resolved_audit = audit_token or os.environ.get("PROXY_AUDIT_TOKEN", "dev-audit-token")
    vault = PrivacySessionVault(detector=EntityDetector(custom_terms=custom_terms))
    audit = PocketBaseAuditLogger(pocketbase_url=pocketbase_url, sqlite_fallback_path=sqlite_path)
    engine = ProxyEngine(
        vault=vault,
        audit_logger=audit,
        upstream_url=upstream_url,
        upstream_api_key=os.environ.get("UPSTREAM_API_KEY"),
        mock_upstream=mock_upstream,
    )
    return ThreadingHTTPServer(
        (host, port),
        make_handler(engine, resolved_clients, resolved_audit, max_body_bytes=max_body_bytes),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="AI Privacy Proxy for LLM Workloads")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--upstream-url", default=os.environ.get("UPSTREAM_LLM_URL"))
    parser.add_argument("--pocketbase-url", default=os.environ.get("PB_URL", "http://127.0.0.1:8090"))
    parser.add_argument("--mock-upstream", action="store_true", help="Use local mock LLM for offline demo")
    parser.add_argument("--max-body-bytes", type=int, default=256 * 1024)
    args = parser.parse_args()

    srv = create_server(
        host=args.host,
        port=args.port,
        upstream_url=args.upstream_url,
        pocketbase_url=args.pocketbase_url,
        mock_upstream=args.mock_upstream or not bool(args.upstream_url),
        max_body_bytes=args.max_body_bytes,
    )
    print(f"AI Privacy Proxy listening on http://{args.host}:{args.port} (mock_upstream={args.mock_upstream or not args.upstream_url})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
        srv.server_close()


if __name__ == "__main__":
    main()
