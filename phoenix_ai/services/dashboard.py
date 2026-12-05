from __future__ import annotations

from datetime import datetime, timedelta, timezone

from ..models import ApiKey, ChatSession, Check


def build_dashboard_data(user_id: int, *, new_api_key: str | None = None) -> dict[str, object]:
    user_checks = Check.query.filter_by(user_id=user_id)
    recent_cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    recent_checks = user_checks.order_by(Check.created_at.desc()).limit(5).all()
    recent_analyses = Check.query.filter(
        Check.user_id == user_id,
        Check.created_at >= recent_cutoff,
    ).count()

    return {
        "api_keys": ApiKey.query.filter_by(user_id=user_id).order_by(ApiKey.created_at.desc()).all(),
        "new_api_key": new_api_key,
        "total_analyses": user_checks.count(),
        "recent_analyses": recent_analyses,
        "saved_conversations": ChatSession.query.filter_by(user_id=user_id).count(),
        "recent_checks": recent_checks,
        "recent_sessions": (
            ChatSession.query.filter_by(user_id=user_id)
            .order_by(ChatSession.updated_at.desc())
            .limit(5)
            .all()
        ),
    }
