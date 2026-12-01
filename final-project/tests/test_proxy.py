"""Adversarial, concurrency, and end-to-end unit/integration tests for AI Privacy Proxy."""

from __future__ import annotations

import concurrent.futures
import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from proxy.detector import EntityDetector, cn_id_valid, ipv4_valid, luhn_valid
from proxy.server import create_server
from proxy.tokenizer import PrivacySessionVault


class TestDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.det = EntityDetector(custom_terms=["Project-Aegis-2026"])

    def test_checksum_validators(self) -> None:
        self.assertTrue(luhn_valid("4532015112830366"))
        self.assertFalse(luhn_valid("4532015112830367"))
        self.assertTrue(cn_id_valid("11010519491231002X"))
        self.assertFalse(cn_id_valid("110105194912310021"))
        self.assertTrue(ipv4_valid("10.66.66.4"))
        self.assertFalse(ipv4_valid("999.10.1.1"))

    def test_detects_all_ten_entity_classes_and_ignores_hard_negatives(self) -> None:
        text = (
            "Contact Prof. Bruce at yuzi.yi@cup.edu.cn or +86 138-0013-8000. "
            "Student ID: 2023030060, IP 10.66.66.4, card 4532-0151-1283-0366, "
            "key sk-proj-AbCdEf1234567890XyZ987654321, SSN 123-45-6789, "
            "CN ID 11010519491231002X, codename Project-Aegis-2026. "
            "Version v1.2.3.4 and invalid card 4532-0151-1283-0367 are safe."
        )
        matches = self.det.detect(text)
        found_types = {m.entity_type for m in matches}
        expected = {
            "PERSON", "EMAIL", "PHONE", "STUDENT_ID", "IPV4",
            "CREDIT_CARD", "API_KEY", "SSN", "CN_ID", "CUSTOM_SECRET",
        }
        self.assertEqual(found_types, expected)
        matched_texts = {m.text for m in matches}
        self.assertNotIn("1.2.3.4", matched_texts)
        self.assertNotIn("4532-0151-1283-0367", matched_texts)


class TestTokenizerVault(unittest.TestCase):
    def test_referential_consistency_and_collision_safe_detokenization(self) -> None:
        vault = PrivacySessionVault()
        emails = [f"user{i}@example.org" for i in range(1, 12)]
        prompt = "Notify " + ", ".join(emails) + f" and cc {emails[0]}."
        res = vault.tokenize("sess-1", prompt, principal_id="alice")
        self.assertIn("[EMAIL_1]", res.sanitized_text)
        self.assertIn("[EMAIL_10]", res.sanitized_text)
        self.assertEqual(res.sanitized_text.count("[EMAIL_1]"), 2)

        llm_reply = "Sent updates to [EMAIL_10], [EMAIL_11], and [EMAIL_1]."
        restored, count = vault.detokenize("sess-1", llm_reply, principal_id="alice")
        self.assertEqual(count, 3)
        self.assertEqual(
            restored,
            "Sent updates to user10@example.org, user11@example.org, and user1@example.org.",
        )

    def test_cross_principal_session_isolation(self) -> None:
        vault = PrivacySessionVault()
        vault.tokenize("shared-id", "Email alice@corp.edu", principal_id="alice")
        vault.tokenize("shared-id", "Email bob@other.org", principal_id="bob")
        restored_a, _ = vault.detokenize("shared-id", "Reply to [EMAIL_1]", principal_id="alice")
        restored_b, _ = vault.detokenize("shared-id", "Reply to [EMAIL_1]", principal_id="bob")
        self.assertEqual(restored_a, "Reply to alice@corp.edu")
        self.assertEqual(restored_b, "Reply to bob@other.org")

    def test_ttl_and_max_sessions_lru_eviction(self) -> None:
        vault = PrivacySessionVault(ttl_seconds=0.05, max_sessions=2)
        vault.tokenize("s1", "a@b.com", principal_id="u")
        vault.tokenize("s2", "c@d.com", principal_id="u")
        vault.tokenize("s3", "e@f.com", principal_id="u")
        self.assertLessEqual(vault.active_session_count(), 2)
        time.sleep(0.08)
        self.assertEqual(vault.active_session_count(), 0)


class TestHardenedHttpProxy(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.pb_received = []

        pb_received_ref = self.pb_received

        class MockPBHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                pb_received_ref.append(json.loads(self.rfile.read(length).decode("utf-8")))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id":"pb_rec_001"}')

            def log_message(self, format: str, *args: object) -> None:
                return

        self.pb_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockPBHandler)
        pb_port = self.pb_srv.server_address[1]
        threading.Thread(target=self.pb_srv.serve_forever, daemon=True).start()

        self.proxy_srv = create_server(
            host="127.0.0.1",
            port=0,
            pocketbase_url=f"http://127.0.0.1:{pb_port}",
            mock_upstream=True,
            sqlite_path=str(Path(self._tmp.name) / "audit.db"),
            client_tokens={"tok-alice": "alice", "tok-bob": "bob"},
            audit_token="tok-audit-admin",
            max_body_bytes=4096,
            custom_terms=("Project-Aegis-2026",),
        )
        self.proxy_port = self.proxy_srv.server_address[1]
        threading.Thread(target=self.proxy_srv.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.proxy_srv.shutdown()
        self.proxy_srv.server_close()
        self.pb_srv.shutdown()
        self.pb_srv.server_close()
        self._tmp.cleanup()

    def _post(self, payload: dict, token: str | None = "tok-alice", session_id: str | None = None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if session_id:
            headers["X-Session-Id"] = session_id
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.proxy_port}/v1/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        return urllib.request.urlopen(req, timeout=5.0)

    def test_auth_and_audit_endpoint_protection(self) -> None:
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post({"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "hi"}]}, token=None)
        self.assertEqual(ctx.exception.code, 401)

        # /audit/recent rejects unauthenticated and regular client tokens
        for bad_tok in (None, "tok-alice"):
            hdrs = {"Authorization": f"Bearer {bad_tok}"} if bad_tok else {}
            req = urllib.request.Request(f"http://127.0.0.1:{self.proxy_port}/audit/recent", headers=hdrs)
            with self.assertRaises(urllib.error.HTTPError) as actx:
                urllib.request.urlopen(req, timeout=5.0)
            self.assertEqual(actx.exception.code, 403)

        # /audit/recent succeeds with audit admin token
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.proxy_port}/audit/recent",
            headers={"Authorization": "Bearer tok-audit-admin"},
        )
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            self.assertEqual(resp.status, 200)

    def test_oversized_payload_rejected_with_413(self) -> None:
        huge = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "A" * 5000}]}
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post(huge)
        self.assertEqual(ctx.exception.code, 413)

    def test_structured_payload_sanitization_and_fail_closed_rejection(self) -> None:
        # 1. Valid text-part array + tool_calls arguments are recursively sanitized & restored
        payload = {
            "model": "gpt-4o-mini",
            "messages": [
                {
                    "role": "user",
                    "content": [{"type": "text", "text": "Email alice@cup.edu.cn about Project-Aegis-2026"}],
                    "tool_calls": [
                        {"id": "call_1", "type": "function", "function": {"name": "notify", "arguments": '{"email":"alice@cup.edu.cn"}'}}
                    ],
                }
            ],
        }
        with self._post(payload, session_id="struct-1") as resp:
            body = json.loads(resp.read().decode("utf-8"))
        upstream_str = json.dumps(body["proxy_debug_upstream_messages"])
        self.assertNotIn("alice@cup.edu.cn", upstream_str)
        self.assertNotIn("Project-Aegis-2026", upstream_str)
        restored_msg = body["choices"][0]["message"]
        self.assertIn("alice@cup.edu.cn", restored_msg["content"])
        self.assertIn("alice@cup.edu.cn", restored_msg["tool_calls"][0]["function"]["arguments"])

        # 2. Unsupported image_url part fails closed with HTTP 400
        bad_payload = {
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}]}],
        }
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post(bad_payload)
        self.assertEqual(ctx.exception.code, 400)

    def test_concurrent_multi_principal_isolation_and_zero_pii_audit(self) -> None:
        def call_worker(idx: int):
            is_alice = idx % 2 == 0
            tok = "tok-alice" if is_alice else "tok-bob"
            email = f"alice{idx}@cup.edu.cn" if is_alice else f"bob{idx}@other.org"
            with self._post(
                {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"Ping {email}"}]},
                token=tok,
                session_id="same-session-id",
            ) as resp:
                return is_alice, email, json.loads(resp.read().decode("utf-8"))

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(call_worker, range(16)))

        for is_alice, email, body in outcomes:
            self.assertNotIn(email, body["proxy_debug_upstream_saw"])
            self.assertIn(email, body["choices"][0]["message"]["content"])

        # Verify PocketBase received zero plaintext emails across all 16 concurrent calls
        audit_dump = json.dumps(self.pb_received)
        for _, email, _ in outcomes:
            self.assertNotIn(email, audit_dump)
        self.assertEqual(len(self.pb_received), 16)
        self.assertEqual(self.pb_received[0]["backend"], "pocketbase")


if __name__ == "__main__":
    unittest.main(verbosity=2)
