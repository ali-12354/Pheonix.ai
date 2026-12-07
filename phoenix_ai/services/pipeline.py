from __future__ import annotations

from ..models import Check, db
from .checker import CheckResult


def persist_check(
    *,
    user_id: int | None,
    api_key_id: int | None,
    input_type: str,
    result: CheckResult,
) -> Check:
    check = Check(
        user_id=user_id,
        api_key_id=api_key_id,
        input_type=input_type,
        input_hash=result.input_hash,
        extracted_urls=result.extracted_urls,
        verdict=result.verdict,
        confidence_score=result.risk_score,
        signals=result.persisted_signals,
    )
    db.session.add(check)
    db.session.commit()
    return check

