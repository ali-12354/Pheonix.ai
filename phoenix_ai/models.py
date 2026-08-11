from __future__ import annotations

from datetime import datetime, timezone

from flask_login import UserMixin

from .extensions import db


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(32), nullable=False, default="user")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)


class ApiKey(db.Model):
    __tablename__ = "api_keys"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    key_hash = db.Column(db.String(128), nullable=False, unique=True, index=True)
    tier = db.Column(db.String(32), nullable=False, default="free")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    revoked = db.Column(db.Boolean, nullable=False, default=False)


class Check(db.Model):
    __tablename__ = "checks"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    api_key_id = db.Column(db.Integer, db.ForeignKey("api_keys.id"), nullable=True, index=True)
    input_type = db.Column(db.String(16), nullable=False)
    input_hash = db.Column(db.String(128), nullable=False, index=True)
    extracted_urls = db.Column(db.JSON, nullable=False, default=list)
    verdict = db.Column(db.String(32), nullable=False)
    confidence_score = db.Column(db.Float, nullable=False)
    signals = db.Column(db.JSON, nullable=False, default=list)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)


class ChatSession(db.Model):
    __tablename__ = "chat_sessions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    title = db.Column(db.String(120), nullable=False, default="New chat")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now, index=True)

    messages = db.relationship("ChatMessage", backref="chat_session", cascade="all, delete-orphan", lazy="dynamic")


class ChatMessage(db.Model):
    __tablename__ = "chat_messages"

    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.Integer, db.ForeignKey("chat_sessions.id"), nullable=False, index=True)
    role = db.Column(db.String(20), nullable=False)
    content = db.Column(db.Text, nullable=False)
    message_metadata = db.Column(db.JSON, nullable=False, default=dict)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)


class VerdictCache(db.Model):
    __tablename__ = "verdict_cache"

    id = db.Column(db.Integer, primary_key=True)
    cache_key = db.Column(db.String(255), nullable=False, unique=True, index=True)
    input_type = db.Column(db.String(16), nullable=False)
    input_hash = db.Column(db.String(128), nullable=False, index=True)
    verdict = db.Column(db.String(32), nullable=False)
    confidence_score = db.Column(db.Float, nullable=False)
    signals = db.Column(db.JSON, nullable=False, default=list)
    extracted_urls = db.Column(db.JSON, nullable=False, default=list)
    rag_context = db.Column(db.JSON, nullable=False, default=list)
    prompt_injection_flagged = db.Column(db.Boolean, nullable=False, default=False)
    cached_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False, index=True)


class RateLimitLog(db.Model):
    __tablename__ = "rate_limit_log"

    id = db.Column(db.Integer, primary_key=True)
    identifier = db.Column(db.String(128), nullable=False, index=True)
    endpoint = db.Column(db.String(128), nullable=False, index=True)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)


class ArchivedCheckLog(db.Model):
    __tablename__ = "archived_check_log"

    id = db.Column(db.Integer, primary_key=True)
    original_check_id = db.Column(db.Integer, nullable=True, index=True)
    input_type = db.Column(db.String(16), nullable=False)
    input_hash = db.Column(db.String(128), nullable=False, index=True)
    verdict = db.Column(db.String(32), nullable=False)
    confidence_score = db.Column(db.Float, nullable=False)
    signals = db.Column(db.JSON, nullable=False, default=list)
    archived_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)


class FlaggedForReview(db.Model):
    __tablename__ = "flagged_for_review"

    id = db.Column(db.Integer, primary_key=True)
    check_id = db.Column(db.Integer, db.ForeignKey("checks.id"), nullable=False, unique=True, index=True)
    reason = db.Column(db.String(255), nullable=False)
    reviewed = db.Column(db.Boolean, nullable=False, default=False)
    admin_notes = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)


class WebhookSubscription(db.Model):
    __tablename__ = "webhook_subscriptions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    api_key_id = db.Column(db.Integer, db.ForeignKey("api_keys.id"), nullable=False, index=True)
    target_url = db.Column(db.String(1024), nullable=False)
    event_type = db.Column(db.String(64), nullable=False, default="analysis.completed")
    secret = db.Column(db.String(255), nullable=False)
    active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    last_delivered_at = db.Column(db.DateTime(timezone=True), nullable=True)


class WebhookDeliveryLog(db.Model):
    __tablename__ = "webhook_delivery_log"

    id = db.Column(db.Integer, primary_key=True)
    webhook_id = db.Column(db.Integer, db.ForeignKey("webhook_subscriptions.id"), nullable=False, index=True)
    check_id = db.Column(db.Integer, db.ForeignKey("checks.id"), nullable=False, index=True)
    status_code = db.Column(db.Integer, nullable=False)
    success = db.Column(db.Boolean, nullable=False, default=False)
    response_text = db.Column(db.Text, nullable=False, default="")
    delivered_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)


class VerdictFeedback(db.Model):
    __tablename__ = "verdict_feedback"

    id = db.Column(db.Integer, primary_key=True)
    check_id = db.Column(db.Integer, db.ForeignKey("checks.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    api_key_id = db.Column(db.Integer, db.ForeignKey("api_keys.id"), nullable=True, index=True)
    is_correct = db.Column(db.Boolean, nullable=False)
    rating = db.Column(db.Integer, nullable=True)
    comment = db.Column(db.Text, nullable=False, default="")
    source = db.Column(db.String(32), nullable=False, default="web")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)


