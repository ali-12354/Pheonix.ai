from __future__ import annotations

from flask import Blueprint, flash, redirect, request, url_for
from flask_login import login_required

from ..extensions import db
from ..models import Check, FlaggedForReview
from ..services.permissions import admin_required

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.post("/flag/<int:check_id>")
@login_required
@admin_required
def flag_check(check_id: int):
    check = db.session.get(Check, check_id)
    if check is None:
        return redirect(url_for("web.admin_dashboard"))
    reason = request.form.get("reason", "Manual review requested").strip() or "Manual review requested"

    flag = FlaggedForReview.query.filter_by(check_id=check.id).first()
    if flag is None:
        db.session.add(FlaggedForReview(check_id=check.id, reason=reason))
    else:
        flag.reason = reason
        flag.reviewed = False

    db.session.commit()
    flash("Check flagged for review.", "success")
    return redirect(url_for("web.admin_dashboard"))


@admin_bp.post("/review/<int:flag_id>")
@login_required
@admin_required
def review_flag(flag_id: int):
    flag = db.session.get(FlaggedForReview, flag_id)
    if flag is None:
        return redirect(url_for("web.admin_dashboard"))
    flag.reviewed = True
    flag.admin_notes = request.form.get("admin_notes", "").strip()
    db.session.commit()
    flash("Review saved.", "success")
    return redirect(url_for("web.admin_dashboard"))
