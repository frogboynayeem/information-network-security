"""OpenAI-compatible AI Privacy Proxy HTTP reverse proxy server.

Intercepts POST /v1/chat/completions, tokenizes sensitive entities before forwarding to an
upstream LLM provider (or local mock upstream for offline demos), restores original entities
in the response, and records zero-PII audit logs in PocketBase.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from .audit import AuditRecord, PocketBaseAuditLogger, utc_now_iso
from .detector import EntityDetector
from .tokenizer import PrivacySessionVault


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

    def process_chat_completion(
        self,
        payload: Dict[str, Any],
        session_id: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        req_id = f"req_{uuid.uuid4().hex[:12]}"
        sid = session_id or f"sess_{uuid.uuid4().hex[:10]}"
        model = str(payload.get("model", "gpt-4o-mini"))
        messages: List[Dict[str, Any]] = payload.get("messages", [])
        if not isinstance(messages, list) or not messages:
            raise ValueError("Request payload must include a non-empty 'messages' list.")

        t0 = time.perf_counter()
        sanitized_messages: List[Dict[str, Any]] = []
        total_detected = 0
        merged_counts: Dict[str, int] = {}
        all_digests: List[str] = []

        for msg in messages:
            msg_copy = dict(msg)
            content = msg_copy.get("content", "")
            if isinstance(content, str) and content:
                res = self.vault.tokenize(sid, content)
                msg_copy["content"] = res.sanitized_text
                total_detected += res.entities_count
                for k, v in res.entity_type_counts.items():
                    merged_counts[k] = merged_counts.get(k, 0) + v
                all_digests.extend(res.entity_hmac_digests)
            sanitized_messages.append(msg_copy)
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
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                restored_text, count = self.vault.detokenize(sid, msg["content"])
                msg["content"] = restored_text
                total_restored += count
        t_detok_ms = (time.perf_counter() - t2) * 1000.0

        backend = self.audit_logger.log(
            AuditRecord(
                request_id=req_id,
                session_id=sid,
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
            )
        )

        headers = {
            "X-Privacy-Proxy-Request-Id": req_id,
            "X-Privacy-Proxy-Session-Id": sid,
            "X-Privacy-Proxy-Entities-Masked": str(total_detected),
            "X-Privacy-Proxy-Entities-Restored": str(total_restored),
            "X-Privacy-Proxy-Audit-Backend": backend,
            "X-Privacy-Proxy-Overhead-Ms": f"{t_tok_ms + t_detok_ms:.3f}",
        }
        return upstream_resp, headers

    def _call_upstream(self, outbound_payload: Dict[str, Any]) -> Dict[str, Any]:
        if self.mock_upstream or not self.upstream_url:
            last_user = ""
            for m in reversed(outbound_payload.get("messages", [])):
                if m.get("role") == "user":
                    last_user = str(m.get("content", ""))
                    break
            reply = (
                f"Acknowledged sanitized request. Summary of received prompt: {last_user}"
            )
            return {
                "id": f"chatcmpl-{uuid.uuid4().hex[:10]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": outbound_payload.get("model", "mock-llm"),
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": reply},
                        "finish_reason": "stop",
                    }
                ],
                "proxy_debug_upstream_saw": last_user,
            }

        body = json.dumps(outbound_payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.upstream_api_key:
            headers["Authorization"] = f"Bearer {self.upstream_api_key}"
        req = urllib.request.Request(self.upstream_url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=30.0) as resp:
            return json.loads(resp.read().decode("utf-8"))


def make_handler(engine: ProxyEngine):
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
                self._send_json(200, {"records": engine.audit_logger.recent(limit=20)})
            else:
                self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            if self.path != "/v1/chat/completions":
                self._send_json(404, {"error": "Endpoint not found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            try:
                payload = json.loads(raw_body.decode("utf-8"))
                sid = self.headers.get("X-Session-Id")
                resp_body, headers = engine.process_chat_completion(payload, session_id=sid)
                self._send_json(200, resp_body, headers)
            except (ValueError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": str(exc)})
            except urllib.error.URLError as exc:
                self._send_json(502, {"error": f"Upstream error: {exc}"})

        def log_message(self, format: str, *args: Any) -> None:
            # Keep stdout clean during automated tests; structured audit logs live in PocketBase.
            return

    return PrivacyProxyHandler


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    upstream_url: Optional[str] = None,
    pocketbase_url: Optional[str] = None,
    mock_upstream: bool = True,
    sqlite_path: str = "audit_fallback.db",
) -> ThreadingHTTPServer:
    vault = PrivacySessionVault(detector=EntityDetector())
    audit = PocketBaseAuditLogger(pocketbase_url=pocketbase_url, sqlite_fallback_path=sqlite_path)
    engine = ProxyEngine(
        vault=vault,
        audit_logger=audit,
        upstream_url=upstream_url,
        upstream_api_key=os.environ.get("UPSTREAM_API_KEY"),
        mock_upstream=mock_upstream,
    )
    return ThreadingHTTPServer((host, port), make_handler(engine))


def main() -> None:
    parser = argparse.ArgumentParser(description="AI Privacy Proxy for LLM Workloads")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--upstream-url", default=os.environ.get("UPSTREAM_LLM_URL"))
    parser.add_argument("--pocketbase-url", default=os.environ.get("PB_URL", "http://127.0.0.1:8090"))
    parser.add_argument("--mock-upstream", action="store_true", help="Use local mock LLM for offline demo")
    args = parser.parse_args()

    srv = create_server(
        host=args.host,
        port=args.port,
        upstream_url=args.upstream_url,
        pocketbase_url=args.pocketbase_url,
        mock_upstream=args.mock_upstream or not bool(args.upstream_url),
    )
    print(f"AI Privacy Proxy listening on http://{args.host}:{args.port} (mock_upstream={args.mock_upstream or not args.upstream_url})")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
