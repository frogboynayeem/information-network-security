"""Automated unit and integration tests for AI Privacy Proxy."""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from proxy.audit import PocketBaseAuditLogger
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

    def test_detects_all_primary_entities_and_ignores_hard_negatives(self) -> None:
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
            "PERSON",
            "EMAIL",
            "PHONE",
            "STUDENT_ID",
            "IPV4",
            "CREDIT_CARD",
            "API_KEY",
            "SSN",
            "CN_ID",
            "CUSTOM_SECRET",
        }
        self.assertEqual(found_types, expected)
        matched_texts = {m.text for m in matches}
        self.assertNotIn("1.2.3.4", matched_texts)
        self.assertNotIn("4532-0151-1283-0367", matched_texts)


class TestTokenizerVault(unittest.TestCase):
    def test_referential_consistency_and_collision_safe_detokenization(self) -> None:
        vault = PrivacySessionVault()
        # Create 11 distinct emails so [EMAIL_1] and [EMAIL_10] coexist
        emails = [f"user{i}@example.org" for i in range(1, 12)]
        prompt = "Notify " + ", ".join(emails) + f" and cc {emails[0]}."
        res = vault.tokenize("sess-1", prompt)
        self.assertIn("[EMAIL_1]", res.sanitized_text)
        self.assertIn("[EMAIL_10]", res.sanitized_text)
        self.assertEqual(res.sanitized_text.count("[EMAIL_1]"), 2)
        for em in emails:
            self.assertNotIn(em, res.sanitized_text)

        llm_reply = "Sent updates to [EMAIL_10], [EMAIL_11], and [EMAIL_1]."
        restored, count = vault.detokenize("sess-1", llm_reply)
        self.assertEqual(count, 3)
        self.assertEqual(
            restored,
            "Sent updates to user10@example.org, user11@example.org, and user1@example.org.",
        )

    def test_ttl_expiration_purges_old_sessions(self) -> None:
        vault = PrivacySessionVault(ttl_seconds=0.05)
        vault.tokenize("ephemeral", "Email alice@cup.edu.cn")
        self.assertEqual(vault.active_session_count(), 1)
        time.sleep(0.08)
        self.assertEqual(vault.active_session_count(), 0)


class TestEndToEndHttpProxy(unittest.TestCase):
    def test_http_roundtrip_with_mock_pocketbase_and_zero_pii_leak(self) -> None:
        pb_received = []

        class MockPBHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                pb_received.append(json.loads(self.rfile.read(length).decode("utf-8")))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id":"pb_rec_001"}')

            def log_message(self, format: str, *args: object) -> None:
                return

        pb_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockPBHandler)
        pb_port = pb_srv.server_address[1]
        pb_thread = threading.Thread(target=pb_srv.serve_forever, daemon=True)
        pb_thread.start()

        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "audit.db")
            proxy_srv = create_server(
                host="127.0.0.1",
                port=0,
                pocketbase_url=f"http://127.0.0.1:{pb_port}",
                mock_upstream=True,
                sqlite_path=db_path,
            )
            proxy_port = proxy_srv.server_address[1]
            proxy_thread = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
            proxy_thread.start()

            try:
                secret_email = "nayeem@cup.edu.cn"
                secret_key = "sk-proj-SecretTokenValue9876543210ABC"
                payload = {
                    "model": "gpt-4o-mini",
                    "messages": [
                        {
                            "role": "user",
                            "content": f"Draft a reply to {secret_email} using key {secret_key}.",
                        }
                    ],
                }
                req = urllib.request.Request(
                    f"http://127.0.0.1:{proxy_port}/v1/chat/completions",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-Session-Id": "demo-e2e"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5.0) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.headers["X-Privacy-Proxy-Audit-Backend"], "pocketbase")
                    self.assertEqual(resp.headers["X-Privacy-Proxy-Entities-Masked"], "2")
                    body = json.loads(resp.read().decode("utf-8"))

                # Upstream saw ONLY synthetic tokens, never plaintext PII
                upstream_saw = body["proxy_debug_upstream_saw"]
                self.assertNotIn(secret_email, upstream_saw)
                self.assertNotIn(secret_key, upstream_saw)
                self.assertIn("[EMAIL_1]", upstream_saw)
                self.assertIn("[API_KEY_1]", upstream_saw)

                # Client received fully restored response
                restored_content = body["choices"][0]["message"]["content"]
                self.assertIn(secret_email, restored_content)
                self.assertIn(secret_key, restored_content)

                # PocketBase received zero plaintext PII
                self.assertEqual(len(pb_received), 1)
                serialized_audit = json.dumps(pb_received[0])
                self.assertNotIn(secret_email, serialized_audit)
                self.assertNotIn(secret_key, serialized_audit)
                self.assertEqual(pb_received[0]["entities_detected"], 2)
                self.assertEqual(len(pb_received[0]["entity_hmac_digests"]), 2)
            finally:
                proxy_srv.shutdown()
                pb_srv.shutdown(); proxy_srv.server_close(); pb_srv.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
