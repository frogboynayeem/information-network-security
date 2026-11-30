"""Hybrid deterministic PII and secret entity detector for AI Privacy Proxy.

Zero external ML dependencies so the proxy fits inside worker-vps's 120 MB cgroup cap.
Implements regex + checksum validation (Luhn, ISO 7064 MOD 11-2) + contextual heuristics,
with Presidio-style span overlap resolution.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, List, Sequence


@dataclass(frozen=True)
class EntityMatch:
    entity_type: str
    start: int
    end: int
    text: str
    score: float


def luhn_valid(number: str) -> bool:
    digits = [int(ch) for ch in number if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def cn_id_valid(code: str) -> bool:
    """Validate 18-digit Chinese Resident Identity Card via ISO 7064 MOD 11-2."""
    if not re.fullmatch(r"[1-9]\d{5}(19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]", code):
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check_map = "10X98765432"
    checksum = sum(int(code[i]) * weights[i] for i in range(17)) % 11
    return check_map[checksum] == code[17].upper()


def ipv4_valid(addr: str) -> bool:
    parts = addr.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 and (p == "0" or not p.startswith("0")) for p in parts)


# Ordered patterns; validators prune false positives before overlap resolution.
_RAW_PATTERNS: Sequence[tuple[str, re.Pattern[str], float]] = (
    ("API_KEY", re.compile(r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{24,})\b"), 0.99),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), 0.98),
    ("SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), 0.95),
    ("CN_ID", re.compile(r"\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b"), 0.97),
    ("CREDIT_CARD", re.compile(r"(?<!\+)(?<!\d)\b\d(?:[ -]?\d){12,18}\b"), 0.95),
    ("PHONE", re.compile(r"(?<!\w)(?:\+86[- ]?1[3-9]\d[- ]?\d{4}[- ]?\d{4}|\+1[- ]?\(?\d{3}\)?[- .]?\d{3}[- .]?\d{4}|\+\d{1,3}[- ]?\d{2,4}[- ]?\d{3,4}[- ]?\d{3,4}|\(?\d{3}\)?[- .]\d{3}[- .]\d{4}|1[3-9]\d-\d{4}-\d{4})(?!\w)"), 0.91),
    ("IPV4", re.compile(r"(?<![vV\d.])\b(?:\d{1,3}\.){3}\d{1,3}\b(?!\.\d)"), 0.88),
    ("STUDENT_ID", re.compile(r"(?i)(?:student\s*(?:id|no\.?|number)|id\s*#?)\s*[:=#]?\s*(\d{8,12})\b"), 0.92),
    ("PERSON", re.compile(r"\b(?:(?:Prof\.|Dr\.|Mr\.|Ms\.|Mrs\.)\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})\b"), 0.85),
)

# Scope case-insensitivity strictly to the contextual keyword so capitalized person names remain exact.
_PERSON_CONTEXT = re.compile(
    r"\b(?i:patient|student|client|employee|contact|author|instructor|signed\s+by|name\s*[:=])\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})\b"
)


class EntityDetector:
    """Detects sensitive entities using deterministic patterns, checksums, and deny-lists."""

    def __init__(self, custom_terms: Iterable[str] = ()) -> None:
        self.custom_terms = tuple(sorted({t.strip() for t in custom_terms if t.strip()}, key=len, reverse=True))

    def detect(self, text: str) -> List[EntityMatch]:
        candidates: List[EntityMatch] = []

        for entity_type, pattern, score in _RAW_PATTERNS:
            for m in pattern.finditer(text):
                if entity_type == "STUDENT_ID":
                    span_start, span_end = m.span(1)
                    raw = m.group(1)
                else:
                    span_start, span_end = m.span()
                    raw = m.group(0)

                if entity_type == "CREDIT_CARD":
                    digits_only = re.sub(r"\D", "", raw)
                    if not (13 <= len(digits_only) <= 19) or not luhn_valid(digits_only):
                        continue
                elif entity_type == "CN_ID" and not cn_id_valid(raw):
                    continue
                elif entity_type == "IPV4" and not ipv4_valid(raw):
                    continue

                candidates.append(EntityMatch(entity_type, span_start, span_end, raw, score))

        for m in _PERSON_CONTEXT.finditer(text):
            candidates.append(EntityMatch("PERSON", m.start(1), m.end(1), m.group(1), 0.84))

        for term in self.custom_terms:
            for m in re.finditer(re.escape(term), text):
                candidates.append(EntityMatch("CUSTOM_SECRET", m.start(), m.end(), m.group(0), 0.99))

        return self._resolve_overlaps(candidates)

    @staticmethod
    def _resolve_overlaps(matches: List[EntityMatch]) -> List[EntityMatch]:
        """Resolve overlapping spans: longer containment wins, then higher score, then earlier start."""
        if not matches:
            return []
        ordered = sorted(matches, key=lambda m: (-(m.end - m.start), -m.score, m.start))
        selected: List[EntityMatch] = []
        for cand in ordered:
            if any(not (cand.end <= kept.start or cand.start >= kept.end) for kept in selected):
                continue
            selected.append(cand)
        selected.sort(key=lambda m: m.start)
        return selected
