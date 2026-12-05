from flask import Blueprint, jsonify, render_template
from flask_login import current_user, login_required

from ..models import ApiKey, ChatSession, Check, FlaggedForReview, User, db
from ..services.dashboard import build_dashboard_data
from ..services.permissions import admin_required
from ..services.feedback import build_transparency_stats

web_bp = Blueprint("web", __name__)


@web_bp.get("/")
@login_required
def index() -> str:
    return render_template("chat.html", footer_text="Developed by Ali Haroon CEO & Co-Founder of Pheonixtech.ai")


@web_bp.get("/health")
def health() -> tuple[dict[str, str], int]:
    return jsonify(status="ok", service="phoenix.ai"), 200


@web_bp.get("/dashboard")
@login_required
def dashboard() -> str:
    return render_template(
        "dashboard.html",
        **build_dashboard_data(current_user.id),
        footer_text="Developed by Ali Haroon CEO & Co-Founder of Pheonixtech.ai",
    )


@web_bp.get("/admin")
@login_required
@admin_required
def admin_dashboard() -> str:
    total_checks = Check.query.count()
    verdict_counts = {
        "safe": Check.query.filter_by(verdict="safe").count(),
        "suspicious": Check.query.filter_by(verdict="suspicious").count(),
        "malicious": Check.query.filter_by(verdict="malicious").count(),
    }
    top_flagged = (
        db.session.query(Check.input_hash, db.func.count(Check.id).label("count"))
        .filter(Check.verdict.in_(["suspicious", "malicious"]))
        .group_by(Check.input_hash)
        .order_by(db.func.count(Check.id).desc())
        .limit(10)
        .all()
    )
    review_queue = FlaggedForReview.query.order_by(FlaggedForReview.reviewed.asc(), FlaggedForReview.created_at.desc()).all()
    api_key_rows = (
        db.session.query(ApiKey, User.email)
        .join(User, ApiKey.user_id == User.id)
        .order_by(ApiKey.created_at.desc(), ApiKey.id.desc())
        .all()
    )
    return render_template(
        "admin.html",
        total_checks=total_checks,
        verdict_counts=verdict_counts,
        top_flagged=top_flagged,
        review_queue=review_queue,
        api_key_rows=api_key_rows,
        footer_text="Developed by Ali Haroon CEO & Co-Founder of Pheonixtech.ai",
    )


@web_bp.get("/transparency")
def transparency() -> str:
    stats = build_transparency_stats()
    recent_sessions = []
    if current_user.is_authenticated:
        recent_sessions = (
            ChatSession.query.filter_by(user_id=current_user.id)
            .order_by(ChatSession.updated_at.desc())
            .limit(5)
            .all()
        )
    return render_template(
        "transparency.html",
        footer_text="Developed by Ali Haroon CEO & Co-Founder of Pheonixtech.ai",
        stats=stats,
        recent_sessions=recent_sessions,
    )


