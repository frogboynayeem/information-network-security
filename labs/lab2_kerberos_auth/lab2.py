"""Lab 2: Implementation of the Kerberos Authentication Mechanism."""

import hashlib
import json
import secrets
import time


def _xor_bytes(data: bytes, key: str) -> bytes:
    k_bytes = key.encode("utf-8")
    return bytes(b ^ k_bytes[i % len(k_bytes)] for i, b in enumerate(data))


def xor_encrypt(data: str | dict, key: str) -> str:
    """Encrypts a string or dict via repeating-key XOR into a hex ciphertext."""
    text = json.dumps(data, sort_keys=True) if isinstance(data, dict) else str(data)
    return _xor_bytes(text.encode("utf-8"), key).hex()


def xor_decrypt(hex_ciphertext: str, key: str) -> str | dict:
    """Decrypts hex XOR ciphertext; returns dict if valid JSON object, else str."""
    try:
        text = _xor_bytes(bytes.fromhex(hex_ciphertext), key).decode("utf-8")
    except Exception as exc:
        raise ValueError(f"Decryption failed: {exc}") from exc
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else text
    except json.JSONDecodeError:
        return text


def _decrypt_json_ticket(hex_ciphertext: str, key: str, label: str) -> dict:
    try:
        data = xor_decrypt(hex_ciphertext, key)
    except ValueError as exc:
        raise PermissionError(f"Invalid/Forged {label} ({exc})") from exc
    if not isinstance(data, dict):
        raise PermissionError(f"Invalid/Forged {label}: malformed JSON payload")
    return data


# Entity 1: Authentication Server (AS) — verifies client identity and issues TGT + K_c_tgs
class AuthenticationServer:
    def __init__(self, tgs_secret_key: str):
        self.tgs_secret_key = tgs_secret_key
        self.user_db = {
            "user01": hashlib.sha256(b"pass123").hexdigest()
        }

    def authenticate(self, user_id: str, password_attempt: str) -> tuple[str, str]:
        expected_hash = self.user_db.get(user_id)
        if not expected_hash:
            raise PermissionError(f"[AS] Unknown user '{user_id}'")

        attempt_hash = hashlib.sha256(password_attempt.encode("utf-8")).hexdigest()
        if attempt_hash != expected_hash:
            raise PermissionError(f"[AS] Incorrect password for user '{user_id}'")

        k_c_tgs = secrets.token_hex(8)
        now, lifetime = int(time.time()), 3600
        tgt = {
            "user_id": user_id,
            "tgs_id": "tgs_auth_server",
            "timestamp": now,
            "lifetime": lifetime,
            "session_key": k_c_tgs,
        }
        session_info = {
            "session_key": k_c_tgs,
            "tgs_id": "tgs_auth_server",
            "timestamp": now,
            "lifetime": lifetime,
        }
        return xor_encrypt(session_info, expected_hash), xor_encrypt(tgt, self.tgs_secret_key)


# Entity 2: Ticket Granting Server (TGS) — verifies TGT + Authenticator and issues ST + K_c_ss
class TicketGrantingServer:
    def __init__(self, tgs_secret_key: str):
        self.tgs_secret_key = tgs_secret_key
        self.service_keys = {"file_service": "ss_secret_key"}

    def request_service_ticket(self, service_name: str, encrypted_tgt: str, encrypted_auth: str) -> tuple[str, str]:
        if not encrypted_tgt:
            raise PermissionError("[TGS] Missing TGT")
        if not encrypted_auth:
            raise PermissionError("[TGS] Missing Authenticator")

        tgt = _decrypt_json_ticket(encrypted_tgt, self.tgs_secret_key, "TGT")
        if not all(k in tgt for k in ("user_id", "session_key", "timestamp", "lifetime")):
            raise PermissionError("[TGS] Corrupted TGT structure")

        now = int(time.time())
        if now - tgt["timestamp"] > tgt["lifetime"]:
            raise PermissionError("[TGS] Expired TGT")

        k_c_tgs, user_id = tgt["session_key"], tgt["user_id"]
        auth = _decrypt_json_ticket(encrypted_auth, k_c_tgs, "Authenticator")
        if auth.get("user_id") != user_id or abs(now - auth.get("timestamp", 0)) > 300:
            raise PermissionError("[TGS] Authenticator verification failed")

        ss_key = self.service_keys.get(service_name)
        if not ss_key:
            raise PermissionError(f"[TGS] Unknown service '{service_name}'")

        k_c_ss, st_lifetime = secrets.token_hex(8), 1800
        st = {
            "user_id": user_id,
            "service_name": service_name,
            "timestamp": now,
            "lifetime": st_lifetime,
            "session_key": k_c_ss,
        }
        service_info = {
            "session_key": k_c_ss,
            "service_name": service_name,
            "timestamp": now,
            "lifetime": st_lifetime,
        }
        return xor_encrypt(service_info, k_c_tgs), xor_encrypt(st, ss_key)


# Entity 3: Service Server (SS) — verifies ST + Authenticator and grants service access permit
class ServiceServer:
    def __init__(self, service_name: str, ss_secret_key: str):
        self.service_name = service_name
        self.ss_secret_key = ss_secret_key

    def access_service(self, encrypted_st: str, encrypted_auth: str) -> str:
        if not encrypted_st:
            raise PermissionError("[SS] Missing Service Ticket (ST)")
        if not encrypted_auth:
            raise PermissionError("[SS] Missing Authenticator")

        st = _decrypt_json_ticket(encrypted_st, self.ss_secret_key, "ST")
        if not all(k in st for k in ("user_id", "service_name", "session_key", "timestamp", "lifetime")):
            raise PermissionError("[SS] Corrupted ST structure")
        if st["service_name"] != self.service_name:
            raise PermissionError("[SS] Service mismatch in ST")

        now = int(time.time())
        if now - st["timestamp"] > st["lifetime"]:
            raise PermissionError("[SS] Expired ST")

        auth = _decrypt_json_ticket(encrypted_auth, st["session_key"], "Authenticator")
        if auth.get("user_id") != st["user_id"] or abs(now - auth.get("timestamp", 0)) > 300:
            raise PermissionError("[SS] Authenticator verification failed")

        return f"ACCESS_GRANTED: Welcome {st['user_id']} to {self.service_name}!"


# Entity 4: Client — coordinates 3-phase authentication across AS, TGS, and SS
class Client:
    def __init__(self, user_id: str, password: str):
        self.user_id = user_id
        self.password = password
        self.user_key = hashlib.sha256(password.encode("utf-8")).hexdigest()
        self.k_c_tgs: str | None = None
        self.encrypted_tgt: str | None = None
        self.k_c_ss: str | None = None
        self.encrypted_st: str | None = None

    def step1_authenticate_as(self, as_server: AuthenticationServer) -> None:
        enc_info, self.encrypted_tgt = as_server.authenticate(self.user_id, self.password)
        info = _decrypt_json_ticket(enc_info, self.user_key, "AS Session Info")
        self.k_c_tgs = info["session_key"]

    def step2_request_ticket_tgs(self, tgs_server: TicketGrantingServer, service_name: str) -> None:
        if not self.k_c_tgs or not self.encrypted_tgt:
            raise PermissionError("[TGS] Missing TGT")
        auth = xor_encrypt({"user_id": self.user_id, "timestamp": int(time.time())}, self.k_c_tgs)
        enc_info, self.encrypted_st = tgs_server.request_service_ticket(service_name, self.encrypted_tgt, auth)
        info = _decrypt_json_ticket(enc_info, self.k_c_tgs, "TGS Service Info")
        self.k_c_ss = info["session_key"]

    def step3_access_service_ss(self, ss_server: ServiceServer) -> str:
        if not self.k_c_ss or not self.encrypted_st:
            raise PermissionError("[SS] Missing Service Ticket (ST)")
        auth = xor_encrypt({"user_id": self.user_id, "timestamp": int(time.time())}, self.k_c_ss)
        return ss_server.access_service(self.encrypted_st, auth)


def run_tests() -> None:
    print("=" * 72)
    print("LAB 2 TEST SUITE: KERBEROS AUTHENTICATION SIMULATION")
    print("=" * 72)

    assert xor_decrypt(xor_encrypt("plain_string_check", "k"), "k") == "plain_string_check"

    as_srv = AuthenticationServer("tgs_secret_key")
    tgs_srv = TicketGrantingServer("tgs_secret_key")
    ss_srv = ServiceServer("file_service", "ss_secret_key")

    print("\n[Scenario 1] Normal Complete Authentication (user01, pass123)")
    c1 = Client("user01", "pass123")
    c1.step1_authenticate_as(as_srv)
    c1.step2_request_ticket_tgs(tgs_srv, "file_service")
    permit = c1.step3_access_service_ss(ss_srv)
    print(f"  Result: {permit} [PASS]")

    scenarios = [
        ("Scenario 2: Wrong Password", lambda: Client("user01", "wrong_pass").step1_authenticate_as(as_srv)),
        (
            "Scenario 3: Forged TGT",
            lambda: tgs_srv.request_service_ticket(
                "file_service",
                xor_encrypt({"user_id": "user01", "session_key": "fk", "timestamp": int(time.time()), "lifetime": 3600}, "bad_key"),
                xor_encrypt({"user_id": "user01", "timestamp": int(time.time())}, "fk"),
            ),
        ),
        (
            "Scenario 4: Forged ST",
            lambda: ss_srv.access_service(
                xor_encrypt({"user_id": "user01", "service_name": "file_service", "session_key": "fk", "timestamp": int(time.time()), "lifetime": 1800}, "bad_key"),
                xor_encrypt({"user_id": "user01", "timestamp": int(time.time())}, "fk"),
            ),
        ),
        (
            "Scenario 5: Missing TGT",
            lambda: tgs_srv.request_service_ticket(
                "file_service", "", xor_encrypt({"user_id": "user01", "timestamp": int(time.time())}, "any_key")
            ),
        ),
    ]

    for title, fn in scenarios:
        print(f"\n[{title}]")
        try:
            fn()
            raise AssertionError(f"{title} unexpectedly succeeded")
        except PermissionError as exc:
            print(f"  Caught expected PermissionError: {exc} [PASS]")

    print("=" * 72)


if __name__ == "__main__":
    run_tests()
