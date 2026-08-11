from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..extensions import db
from ..models import ArchivedCheckLog, Check, RateLimitLog, VerdictCache


def run_retention_cleanup(*, retention_days: int) -> dict[str, int]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)

    expired_cache = VerdictCache.query.filter(VerdictCache.expires_at <= datetime.now(timezone.utc)).all()
    for entry in expired_cache:
        db.session.delete(entry)

    stale_checks = Check.query.filter(Check.created_at < cutoff).all()
    archived = 0
    for check in stale_checks:
        archived_log = ArchivedCheckLog()
        archived_log.original_check_id = check.id
        archived_log.input_type = check.input_type
        archived_log.input_hash = check.input_hash
        archived_log.verdict = check.verdict
        archived_log.confidence_score = check.confidence_score
        archived_log.signals = check.signals
        db.session.add(archived_log)
        db.session.delete(check)
        archived += 1

    stale_logs = RateLimitLog.query.filter(RateLimitLog.timestamp < cutoff).all()
    rate_logs_deleted = len(stale_logs)
    for log_entry in stale_logs:
        db.session.delete(log_entry)

    db.session.commit()
    return {
        "expired_cache_deleted": len(expired_cache),
        "checks_archived": archived,
        "rate_limit_logs_deleted": rate_logs_deleted,
    }
