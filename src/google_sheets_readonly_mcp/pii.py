"""Lightweight PII scanner for emails and phone numbers in spreadsheet cells."""
from __future__ import annotations

import re

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d\s().-]{7,16}\d)(?!\d)")


def find_pii(text: str) -> list[str]:
    """Return list of PII categories detected in `text` (empty if clean)."""
    hits: list[str] = []
    if not text:
        return hits
    if EMAIL_RE.search(text):
        hits.append("email")
    for m in PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 9 <= len(digits) <= 13:
            # Exclude ISO dates like 2026-12-06 or pure ranges like 2025-2026
            if not re.fullmatch(r"\d{4}[-/.]\d{2}[-/.]\d{2}", m.group(0).strip()):
                hits.append("phone")
                break
    return hits
