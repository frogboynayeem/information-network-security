"""Session-scoped reversible synthetic tokenizer and de-tokenizer vault.

Binds every session to an authenticated principal_id so distinct clients cannot share or
hijack token mappings even if they submit identical X-Session-Id values. Enforces both
session TTL expiration and a bounded max_sessions LRU cap.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .detector import EntityDetector, EntityMatch


@dataclass
class TokenizeResult:
    sanitized_text: str
    entities_count: int
    entity_type_counts: Dict[str, int]
    entity_hmac_digests: List[str]


@dataclass
class _SessionState:
    principal_id: str
    created_at: float = field(default_factory=time.monotonic)
    last_used: float = field(default_factory=time.monotonic)
    raw_to_token: Dict[str, str] = field(default_factory=dict)
    token_to_raw: Dict[str, str] = field(default_factory=dict)
    type_counters: Dict[str, int] = field(default_factory=dict)


class PrivacySessionVault:
    """Thread-safe reversible pseudonymization vault with principal isolation, TTL, and LRU cap."""

    def __init__(
        self,
        detector: EntityDetector | None = None,
        ttl_seconds: float = 1800.0,
        max_sessions: int = 1024,
        audit_hmac_key: bytes | None = None,
    ) -> None:
        self.detector = detector or EntityDetector()
        self.ttl_seconds = ttl_seconds
        self.max_sessions = max(1, max_sessions)
        env_key = os.environ.get("AUDIT_HMAC_KEY_HEX")
        if audit_hmac_key is not None:
            self._hmac_key = audit_hmac_key
        elif env_key:
            self._hmac_key = bytes.fromhex(env_key)
        else:
            self._hmac_key = os.urandom(32)
        self._lock = threading.Lock()
        self._sessions: Dict[str, _SessionState] = {}

    @staticmethod
    def _scope_key(principal_id: str, session_id: str) -> str:
        return f"{principal_id}:{session_id}"

    def _evict_locked(self, now: float) -> None:
        expired = [k for k, st in self._sessions.items() if now - st.last_used > self.ttl_seconds]
        for k in expired:
            del self._sessions[k]
        while len(self._sessions) >= self.max_sessions:
            oldest_key = min(self._sessions.items(), key=lambda kv: kv[1].last_used)[0]
            del self._sessions[oldest_key]

    def _get_or_create_session(self, principal_id: str, session_id: str) -> _SessionState:
        now = time.monotonic()
        key = self._scope_key(principal_id, session_id)
        state = self._sessions.get(key)
        if state is not None and (now - state.last_used) <= self.ttl_seconds:
            state.last_used = now
            return state
        self._evict_locked(now)
        state = _SessionState(principal_id=principal_id, created_at=now, last_used=now)
        self._sessions[key] = state
        return state

    def _hmac_digest(self, entity_type: str, raw_value: str) -> str:
        payload = f"{entity_type}:{raw_value}".encode("utf-8")
        return hmac.new(self._hmac_key, payload, hashlib.sha256).hexdigest()[:16]

    def tokenize(self, session_id: str, text: str, principal_id: str = "default") -> TokenizeResult:
        matches: List[EntityMatch] = self.detector.detect(text)
        if not matches:
            return TokenizeResult(text, 0, {}, [])

        type_counts: Dict[str, int] = {}
        digests: List[str] = []

        with self._lock:
            state = self._get_or_create_session(principal_id, session_id)
            out_parts: List[str] = []
            cursor = 0
            for m in matches:
                out_parts.append(text[cursor:m.start])
                token = state.raw_to_token.get(m.text)
                if token is None:
                    count = state.type_counters.get(m.entity_type, 0) + 1
                    state.type_counters[m.entity_type] = count
                    token = f"[{m.entity_type}_{count}]"
                    state.raw_to_token[m.text] = token
                    state.token_to_raw[token] = m.text
                out_parts.append(token)
                cursor = m.end
                type_counts[m.entity_type] = type_counts.get(m.entity_type, 0) + 1
                digests.append(self._hmac_digest(m.entity_type, m.text))
            out_parts.append(text[cursor:])

        return TokenizeResult(
            sanitized_text="".join(out_parts),
            entities_count=len(matches),
            entity_type_counts=type_counts,
            entity_hmac_digests=digests,
        )

    def detokenize(self, session_id: str, text: str, principal_id: str = "default") -> Tuple[str, int]:
        """Restore synthetic tokens back to original entities, longest-token-first."""
        key = self._scope_key(principal_id, session_id)
        with self._lock:
            state = self._sessions.get(key)
            if state is None or not state.token_to_raw:
                return text, 0
            now = time.monotonic()
            if now - state.last_used > self.ttl_seconds:
                del self._sessions[key]
                return text, 0
            state.last_used = now
            mapping = dict(state.token_to_raw)

        tokens_sorted = sorted(mapping.keys(), key=len, reverse=True)
        pattern = re.compile("|".join(re.escape(tok) for tok in tokens_sorted))
        restored_count = 0

        def _replace(match: re.Match[str]) -> str:
            nonlocal restored_count
            restored_count += 1
            return mapping[match.group(0)]

        return pattern.sub(_replace, text), restored_count

    def active_session_count(self) -> int:
        with self._lock:
            now = time.monotonic()
            return sum(1 for st in self._sessions.values() if now - st.last_used <= self.ttl_seconds)

    def purge_session(self, session_id: str, principal_id: str = "default") -> None:
        with self._lock:
            self._sessions.pop(self._scope_key(principal_id, session_id), None)
