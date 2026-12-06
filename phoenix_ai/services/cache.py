from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ..extensions import db
from ..models import VerdictCache

CACHE_VERSION = "v2"


@dataclass(frozen=True)
class CachedVerdict:
    verdict: str
    risk_score: float
    signals: list[str]
    extracted_urls: list[str]
    rag_context: list[str]
    prompt_injection_flagged: bool


def build_cache_key(input_type: str, input_hash: str) -> str:
    return f"{CACHE_VERSION}:{input_type}:{input_hash}"


def get_cached_verdict(input_type: str, input_hash: str) -> CachedVerdict | None:
    cache_key = build_cache_key(input_type, input_hash)
    now = datetime.now(timezone.utc)
    entry = (
        VerdictCache.query.filter_by(cache_key=cache_key)
        .filter(VerdictCache.expires_at > now)
        .first()
    )
    if entry is None:
        return None
    return CachedVerdict(
        verdict=entry.verdict,
        risk_score=entry.confidence_score,
        signals=list(entry.signals or []),
        extracted_urls=list(entry.extracted_urls or []),
        rag_context=list(entry.rag_context or []),
        prompt_injection_flagged=bool(entry.prompt_injection_flagged),
    )


def store_cached_verdict(*, input_type: str, input_hash: str, verdict: str, risk_score: float, signals: list[str], extracted_urls: list[str], rag_context: list[str], prompt_injection_flagged: bool, ttl_seconds: int) -> VerdictCache:
    now = datetime.now(timezone.utc)
    cache_key = build_cache_key(input_type, input_hash)
    entry = VerdictCache.query.filter_by(cache_key=cache_key).first()
    if entry is None:
        entry = VerdictCache(cache_key=cache_key, input_type=input_type, input_hash=input_hash)

    entry.verdict = verdict
    entry.confidence_score = risk_score
    entry.signals = signals
    entry.extracted_urls = extracted_urls
    entry.rag_context = rag_context
    entry.prompt_injection_flagged = prompt_injection_flagged
    entry.cached_at = now
    entry.expires_at = now + timedelta(seconds=ttl_seconds)

    db.session.add(entry)
    db.session.commit()
    return entry


def purge_expired_cache_entries() -> int:
    now = datetime.now(timezone.utc)
    expired = VerdictCache.query.filter(VerdictCache.expires_at <= now).all()
    count = len(expired)
    for entry in expired:
        db.session.delete(entry)
    if count:
        db.session.commit()
    return count
