"""Structured audit logger targeting PocketBase REST API with local SQLite fallback.

Stores metadata, entity type counts, latency timings, and keyed HMAC digests only.
Detected plaintext entities are excluded from audit records.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional


@dataclass
class AuditRecord:
    request_id: str
    session_id: str
    principal_id: str
    timestamp_utc: str
    upstream_model: str
    entities_detected: int
    entities_restored: int
    entity_type_counts: Dict[str, int]
    entity_hmac_digests: List[str]
    sanitized_prompt_sha256: str
    latency_tokenize_ms: float
    latency_upstream_ms: float
    latency_detokenize_ms: float
    status: str
    backend: str = "pocketbase"


class PocketBaseAuditLogger:
    """Writes privacy audit records to PocketBase REST API, falling back to local SQLite."""

    def __init__(
        self,
        pocketbase_url: Optional[str] = None,
        collection: str = "privacy_audit_logs",
        auth_token: Optional[str] = None,
        sqlite_fallback_path: str | Path = "audit_fallback.db",
        timeout_seconds: float = 2.0,
    ) -> None:
        self.pocketbase_url = pocketbase_url.rstrip("/") if pocketbase_url else None
        self.collection = collection
        self.auth_token = auth_token
        self.timeout_seconds = timeout_seconds
        self.sqlite_path = Path(sqlite_fallback_path)
        self._lock = threading.Lock()
        self._init_sqlite()

    def _init_sqlite(self) -> None:
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS privacy_audit_logs (
                    request_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    upstream_model TEXT NOT NULL,
                    entities_detected INTEGER NOT NULL,
                    entities_restored INTEGER NOT NULL,
                    entity_type_counts TEXT NOT NULL,
                    entity_hmac_digests TEXT NOT NULL,
                    sanitized_prompt_sha256 TEXT NOT NULL,
                    latency_tokenize_ms REAL NOT NULL,
                    latency_upstream_ms REAL NOT NULL,
                    latency_detokenize_ms REAL NOT NULL,
                    status TEXT NOT NULL,
                    backend TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def log(self, record: AuditRecord) -> str:
        """Persist audit record to PocketBase if configured/reachable, else SQLite fallback."""
        backend = "sqlite_fallback"
        if self.pocketbase_url:
            endpoint = f"{self.pocketbase_url}/api/collections/{self.collection}/records"
            payload = asdict(record)
            payload["backend"] = "pocketbase"
            body = json.dumps(payload).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            if self.auth_token:
                headers["Authorization"] = f"Bearer {self.auth_token}"
            req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                    if 200 <= resp.status < 300:
                        backend = "pocketbase"
            except (urllib.error.URLError, TimeoutError, OSError):
                backend = "sqlite_fallback"

        with self._lock, sqlite3.connect(self.sqlite_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO privacy_audit_logs VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                )
                """,
                (
                    record.request_id,
                    record.session_id,
                    record.principal_id,
                    record.timestamp_utc,
                    record.upstream_model,
                    record.entities_detected,
                    record.entities_restored,
                    json.dumps(record.entity_type_counts, sort_keys=True),
                    json.dumps(record.entity_hmac_digests),
                    record.sanitized_prompt_sha256,
                    record.latency_tokenize_ms,
                    record.latency_upstream_ms,
                    record.latency_detokenize_ms,
                    record.status,
                    backend,
                ),
            )
            conn.commit()
        return backend

    def recent(self, limit: int = 20) -> List[Dict[str, object]]:
        with self._lock, sqlite3.connect(self.sqlite_path) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM privacy_audit_logs ORDER BY timestamp_utc DESC LIMIT ?",
                (limit,),
            ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["entity_type_counts"] = json.loads(item["entity_type_counts"])
            item["entity_hmac_digests"] = json.loads(item["entity_hmac_digests"])
            results.append(item)
        return results


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
