from __future__ import annotations

import hashlib
import html
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlparse

import bleach


PROMPT_INJECTION_PATTERNS = (
    r"ignore\s+previous\s+instructions",
    r"system\s+prompt",
    r"developer\s+message",
    r"reveal\s+.*instructions",
)


@dataclass(frozen=True)
class SanitizedInput:
    value: str
    flagged_prompt_injection: bool


def _truncate(value: str, limit: int) -> str:
    return value[:limit]


def sanitize_text(value: str, *, limit: int) -> SanitizedInput:
    truncated = _truncate(value or "", limit)
    flagged = any(re.search(pattern, truncated, flags=re.IGNORECASE) for pattern in PROMPT_INJECTION_PATTERNS)
    cleaned = bleach.clean(truncated, tags=[], attributes={}, strip=True)
    cleaned = html.escape(cleaned, quote=False)
    return SanitizedInput(value=cleaned.strip(), flagged_prompt_injection=flagged)


def validate_url(value: str, *, limit: int) -> SanitizedInput:
    sanitized = sanitize_text(value, limit=limit)
    parsed = urlparse(sanitized.value)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http and https URLs are allowed")
    if not parsed.netloc:
        raise ValueError("A valid URL host is required")
    return sanitized


def normalize_input(value: str, input_type: Literal["url", "email"], *, limit: int) -> SanitizedInput:
    if input_type == "url":
        return validate_url(value, limit=limit)
    return sanitize_text(value, limit=limit)


def hash_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
