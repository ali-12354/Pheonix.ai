from __future__ import annotations

import hmac
import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

import requests
from flask import current_app

from ..extensions import db
from ..models import Check, WebhookDeliveryLog, WebhookSubscription


@dataclass(frozen=True)
class WebhookDeliverySummary:
    attempted: int
    delivered: int
    failed: int


def create_webhook_secret() -> str:
    return secrets.token_urlsafe(32)


def build_webhook_payload(check: Check) -> dict[str, object]:
    return {
        "event": "analysis.completed",
        "check": {
            "id": check.id,
            "input_type": check.input_type,
            "input_hash": check.input_hash,
            "verdict": check.verdict,
            "confidence_score": check.confidence_score,
            "signals": check.signals,
            "extracted_urls": check.extracted_urls,
            "created_at": check.created_at.isoformat(),
        },
    }


def sign_payload(payload: dict[str, object], secret: str) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), encoded, hashlib.sha256).hexdigest()


def deliver_webhooks_for_check(check: Check) -> WebhookDeliverySummary:
    subscriptions = WebhookSubscription.query.filter_by(active=True, event_type="analysis.completed", user_id=check.user_id).all()
    attempted = delivered = failed = 0
    if not subscriptions:
        return WebhookDeliverySummary(attempted=0, delivered=0, failed=0)

    payload = build_webhook_payload(check)
    timeout_seconds = current_app.config.get("WEBHOOK_TIMEOUT_SECONDS", 5)
    for subscription in subscriptions:
        attempted += 1
        signature = sign_payload(payload, subscription.secret)
        try:
            response = requests.post(
                subscription.target_url,
                json=payload,
                headers={"X-Phoenix-Signature": signature, "X-Phoenix-Event": subscription.event_type},
                timeout=timeout_seconds,
            )
            success = 200 <= response.status_code < 300
            if success:
                delivered += 1
                subscription.last_delivered_at = datetime.now(timezone.utc)
            else:
                failed += 1
            db.session.add(
                WebhookDeliveryLog(
                    webhook_id=subscription.id,
                    check_id=check.id,
                    status_code=response.status_code,
                    success=success,
                    response_text=(response.text or "")[:2000],
                )
            )
        except requests.RequestException as exc:
            failed += 1
            db.session.add(
                WebhookDeliveryLog(
                    webhook_id=subscription.id,
                    check_id=check.id,
                    status_code=0,
                    success=False,
                    response_text=str(exc)[:2000],
                )
            )

    db.session.commit()
    return WebhookDeliverySummary(attempted=attempted, delivered=delivered, failed=failed)
