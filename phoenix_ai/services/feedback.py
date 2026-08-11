from __future__ import annotations

from dataclasses import dataclass

from ..extensions import db
from ..models import Check, VerdictFeedback


@dataclass(frozen=True)
class FeedbackSummary:
    submitted: bool
    feedback_id: int | None


def record_feedback(*, check_id: int, is_correct: bool, rating: int | None, comment: str, source: str, user_id: int | None = None, api_key_id: int | None = None) -> VerdictFeedback:
    check = db.session.get(Check, check_id)
    if check is None:
        raise ValueError("check_id not found")

    feedback = VerdictFeedback(
        check_id=check.id,
        user_id=user_id,
        api_key_id=api_key_id,
        is_correct=is_correct,
        rating=rating,
        comment=(comment or "").strip(),
        source=source,
    )
    db.session.add(feedback)
    db.session.commit()
    return feedback


def build_transparency_stats() -> dict[str, object]:
    total_checks = Check.query.count()
    verdict_distribution = {
        "safe": Check.query.filter_by(verdict="safe").count(),
        "suspicious": Check.query.filter_by(verdict="suspicious").count(),
        "malicious": Check.query.filter_by(verdict="malicious").count(),
    }
    total_feedback = VerdictFeedback.query.count()
    correct_feedback = VerdictFeedback.query.filter_by(is_correct=True).count()
    average_accuracy = (correct_feedback / total_feedback) if total_feedback else 0.0
    return {
        "total_checks": total_checks,
        "verdict_distribution": verdict_distribution,
        "total_feedback": total_feedback,
        "correct_feedback": correct_feedback,
        "average_accuracy": average_accuracy,
    }
