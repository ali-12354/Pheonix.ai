from __future__ import annotations

from flask import Blueprint, jsonify, request

from ..extensions import csrf
from ..models import WebhookSubscription, db
from ..services.api_auth import authenticate_api_key, get_bearer_token
from ..services.webhooks import create_webhook_secret

webhooks_bp = Blueprint("webhooks", __name__, url_prefix="/api/v1/webhooks")
csrf.exempt(webhooks_bp)


def _require_paid_identity():
    identity = authenticate_api_key(get_bearer_token())
    if identity is None:
        return None, (jsonify(error="Missing or invalid API key"), 401)
    if identity.api_key.tier != "paid":
        return None, (jsonify(error="Webhook support is available for paid API keys only"), 403)
    return identity, None


@webhooks_bp.post("")
def create_webhook() -> tuple[dict[str, object], int]:
    identity, error_response = _require_paid_identity()
    if error_response is not None:
        return error_response

    payload = request.get_json(silent=True) or {}
    target_url = payload.get("target_url", "")
    event_type = payload.get("event_type", "analysis.completed")

    if not isinstance(target_url, str) or not target_url.strip():
        return jsonify(error="target_url is required"), 400
    if not isinstance(event_type, str) or not event_type.strip():
        event_type = "analysis.completed"

    secret = create_webhook_secret()
    subscription = WebhookSubscription(
        user_id=identity.user_id,
        api_key_id=identity.api_key.id,
        target_url=target_url.strip(),
        event_type=event_type.strip(),
        secret=secret,
    )
    db.session.add(subscription)
    db.session.commit()

    return (
        jsonify(
            id=subscription.id,
            target_url=subscription.target_url,
            event_type=subscription.event_type,
            active=subscription.active,
            secret=secret,
        ),
        201,
    )


@webhooks_bp.get("")
def list_webhooks() -> tuple[dict[str, object], int]:
    identity, error_response = _require_paid_identity()
    if error_response is not None:
        return error_response

    subscriptions = WebhookSubscription.query.filter_by(user_id=identity.user_id).order_by(WebhookSubscription.created_at.desc()).all()
    return (
        jsonify(
            webhooks=[
                {
                    "id": subscription.id,
                    "target_url": subscription.target_url,
                    "event_type": subscription.event_type,
                    "active": subscription.active,
                    "created_at": subscription.created_at.isoformat(),
                    "last_delivered_at": subscription.last_delivered_at.isoformat() if subscription.last_delivered_at else None,
                }
                for subscription in subscriptions
            ]
        ),
        200,
    )


@webhooks_bp.delete("/<int:webhook_id>")
def disable_webhook(webhook_id: int) -> tuple[dict[str, object], int]:
    identity, error_response = _require_paid_identity()
    if error_response is not None:
        return error_response

    subscription = WebhookSubscription.query.filter_by(id=webhook_id, user_id=identity.user_id).first()
    if subscription is None:
        return jsonify(error="Webhook not found"), 404

    subscription.active = False
    db.session.commit()
    return jsonify(message="Webhook disabled"), 200
