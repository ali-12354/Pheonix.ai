from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required, login_user, logout_user

from ..extensions import db
from ..forms import LoginForm, RegisterForm
from ..models import ApiKey, User
from ..services.auth import generate_api_key, hash_api_key, hash_password, verify_password
from ..services.dashboard import build_dashboard_data

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


@auth_bp.route("/register", methods=["GET", "POST"])
def register() -> str:
    if current_user.is_authenticated:
        return redirect(url_for("web.index"))

    form = RegisterForm()
    if form.validate_on_submit():
        email = form.email.data.lower().strip()
        existing_user = User.query.filter_by(email=email).first()
        if existing_user is not None:
            flash("An account already exists for that email.", "error")
            return render_template("auth/register.html", form=form)

        user = User(email=email, password_hash=hash_password(form.password.data))
        db.session.add(user)
        db.session.commit()
        login_user(user)
        flash("Account created.", "success")
        return redirect(url_for("web.index"))

    return render_template("auth/register.html", form=form)


@auth_bp.route("/login", methods=["GET", "POST"])
def login() -> str:
    if current_user.is_authenticated:
        return redirect(url_for("web.index"))

    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data.lower().strip()
        user = User.query.filter_by(email=email).first()
        if user is None or not verify_password(form.password.data, user.password_hash):
            flash("Invalid email or password.", "error")
            return render_template("auth/login.html", form=form)

        login_user(user)
        flash("Signed in.", "success")
        next_url = request.args.get("next")
        return redirect(next_url or url_for("web.index"))

    return render_template("auth/login.html", form=form)


@auth_bp.post("/logout")
@login_required
def logout() -> str:
    logout_user()
    flash("Signed out.", "success")
    return redirect(url_for("web.index"))


@auth_bp.post("/api-keys/create")
@login_required
def create_api_key() -> str:
    plain_text_key = generate_api_key()
    api_key = ApiKey(user_id=current_user.id, key_hash=hash_api_key(plain_text_key))
    db.session.add(api_key)
    db.session.commit()
    return render_template(
        "dashboard.html",
        **build_dashboard_data(current_user.id, new_api_key=plain_text_key),
        footer_text="Developed by Ali Haroon CEO & Co-Founder of Pheonixtech.ai",
    )


@auth_bp.post("/api-keys/<int:key_id>/revoke")
@login_required
def revoke_api_key(key_id: int):
    api_key = ApiKey.query.filter_by(id=key_id, user_id=current_user.id).first_or_404()
    api_key.revoked = True
    db.session.commit()
    flash("API key revoked.", "success")
    return redirect(url_for("web.dashboard"))
