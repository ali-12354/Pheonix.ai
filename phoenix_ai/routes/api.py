from flask import Blueprint, current_app, jsonify, request

from ..extensions import csrf
from flask_login import current_user, login_required

from ..models import Check, RateLimitLog, VerdictFeedback, db
from ..services.api_auth import authenticate_api_key, get_bearer_token
from ..security import hash_text, normalize_input
from ..services.checker import analyze_submission, split_source_status
from ..services.cache import get_cached_verdict, purge_expired_cache_entries, store_cached_verdict
from ..services.checker import make_result_from_cached_verdict
from ..services.pipeline import persist_check
from ..services.synthesis import synthesize_verdict
from ..services.webhooks import deliver_webhooks_for_check
from ..services.feedback import build_transparency_stats, record_feedback

api_bp = Blueprint("api", __name__)
csrf.exempt(api_bp)


@api_bp.get("/health")
def api_health() -> tuple[dict[str, str], int]:
    return jsonify(status="ok", api="v1"), 200


@api_bp.post("/check")
def check() -> tuple[dict[str, object], int]:
    payload = request.get_json(silent=True) or {}
    input_value = payload.get("input", "")
    input_type = payload.get("type", "")

    if not isinstance(input_value, str) or not isinstance(input_type, str):
        return jsonify(error="input and type must be strings"), 400

    identity = authenticate_api_key(get_bearer_token())
    if identity is None:
        return jsonify(error="Missing or invalid API key"), 401

    try:
        normalized_input = normalize_input(
            input_value,
            input_type,
            limit=current_app.config["MAX_URL_LENGTH"] if input_type == "url" else current_app.config["MAX_TEXT_LENGTH"],
        )
        input_hash = hash_text(normalized_input.value)
        cached_verdict = get_cached_verdict(input_type, input_hash)
        if cached_verdict is not None:
            result = make_result_from_cached_verdict(
                normalized_input=normalized_input.value,
                input_hash=input_hash,
                cached_verdict=cached_verdict,
            )
        else:
            result = analyze_submission(
                input_value,
                input_type,
                url_limit=current_app.config["MAX_URL_LENGTH"],
                text_limit=current_app.config["MAX_TEXT_LENGTH"],
            )
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    check = persist_check(
        user_id=identity.user_id,
        api_key_id=identity.api_key.id,
        input_type=input_type,
        result=result,
    )

    db.session.add(
        RateLimitLog(
            identifier=f"api_key:{identity.api_key.id}",
            endpoint="/api/v1/check",
        )
    )
    db.session.commit()

    store_cached_verdict(
        input_type=input_type,
        input_hash=result.input_hash,
        verdict=result.verdict,
        risk_score=result.risk_score,
        signals=result.persisted_signals,
        extracted_urls=result.extracted_urls,
        rag_context=result.rag_context,
        prompt_injection_flagged=result.prompt_injection_flagged,
        ttl_seconds=(
            min(current_app.config["CACHE_TTL_SECONDS"], 1800)
            if current_app.config.get("GOOGLE_SAFE_BROWSING_API_KEY")
            else current_app.config["CACHE_TTL_SECONDS"]
        ),
    )

    webhook_summary = deliver_webhooks_for_check(check)
    synthesis = synthesize_verdict(
        input_text=result.normalized_input,
        verdict=result.verdict,
        risk_score=result.risk_score,
        signals=result.signals,
        diagnostics=result.diagnostics,
        rag_context=result.rag_context,
    )

    return (
        jsonify(
            check_id=check.id,
            verdict=result.verdict,
            risk_score=result.risk_score,
            risk_score_semantics="Uncalibrated analysis index from 0 to 1; not a probability",
            confidence_score=result.risk_score,
            signals=result.signals,
            diagnostics=result.diagnostics,
            explanation=synthesis.explanation,
            recommended_action=synthesis.recommended_action,
            extracted_urls=result.extracted_urls,
            rag_context=result.rag_context,
            prompt_injection_flagged=result.prompt_injection_flagged,
            synthesis={
                "used_llm": synthesis.used_llm,
                "recommended_action": synthesis.recommended_action,
                "confidence_summary": synthesis.confidence_summary,
                "risk_summary": synthesis.confidence_summary,
                "risk_score": result.risk_score,
            },
            cache_hit="Served from verdict cache" in result.signals,
            webhook_delivery={
                "attempted": webhook_summary.attempted,
                "delivered": webhook_summary.delivered,
                "failed": webhook_summary.failed,
            },
        ),
        200,
    )


@api_bp.post("/explain")
def explain() -> tuple[dict[str, object], int]:
    payload = request.get_json(silent=True) or {}
    input_value = payload.get("input", "")
    input_type = payload.get("type", "")

    if not isinstance(input_value, str) or not isinstance(input_type, str):
        return jsonify(error="input and type must be strings"), 400

    identity = authenticate_api_key(get_bearer_token())
    if identity is None:
        return jsonify(error="Missing or invalid API key"), 401

    try:
        result = analyze_submission(
            input_value,
            input_type,
            url_limit=current_app.config["MAX_URL_LENGTH"],
            text_limit=current_app.config["MAX_TEXT_LENGTH"],
        )
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    synthesis = synthesize_verdict(
        input_text=result.normalized_input,
        verdict=result.verdict,
        risk_score=result.risk_score,
        signals=result.signals,
        diagnostics=result.diagnostics,
        rag_context=result.rag_context,
    )

    return (
        jsonify(
            verdict=synthesis.verdict,
            risk_score=result.risk_score,
            confidence_summary=synthesis.confidence_summary,
            risk_summary=synthesis.confidence_summary,
            confidence_score=result.risk_score,
            risk_score_semantics="Uncalibrated analysis index from 0 to 1; not a probability",
            explanation=synthesis.explanation,
            recommended_action=synthesis.recommended_action,
            used_llm=synthesis.used_llm,
            signals=result.signals,
            diagnostics=result.diagnostics,
            rag_context=result.rag_context,
        ),
        200,
    )


@api_bp.post("/maintenance/cleanup")
def maintenance_cleanup() -> tuple[dict[str, object], int]:
    identity = authenticate_api_key(get_bearer_token())
    if identity is None or identity.api_key.tier != "paid":
        return jsonify(error="Missing or invalid API key"), 401

    result = purge_expired_cache_entries()
    return jsonify(**result), 200


@api_bp.get("/history")
def history() -> tuple[dict[str, object], int]:
    identity = authenticate_api_key(get_bearer_token())
    if identity is None:
        return jsonify(error="Missing or invalid API key"), 401

    checks = (
        Check.query.filter_by(api_key_id=identity.api_key.id)
        .order_by(Check.created_at.desc())
        .limit(50)
        .all()
    )

    return (
        jsonify(
            history=[
                {
                    "id": check.id,
                    "input_type": check.input_type,
                    "verdict": check.verdict,
                    "risk_score": check.confidence_score,
                    "confidence_score": check.confidence_score,
                    "signals": split_source_status(check.signals)[0],
                    "diagnostics": split_source_status(check.signals)[1],
                    "created_at": check.created_at.isoformat(),
                }
                for check in checks
            ]
        ),
        200,
    )


@api_bp.get("/usage")
def usage() -> tuple[dict[str, object], int]:
    identity = authenticate_api_key(get_bearer_token())
    if identity is None:
        return jsonify(error="Missing or invalid API key"), 401

    count = RateLimitLog.query.filter_by(identifier=f"api_key:{identity.api_key.id}", endpoint="/api/v1/check").count()
    return (
        jsonify(
            api_key_id=identity.api_key.id,
            checks_used=count,
            tier=identity.api_key.tier,
        ),
        200,
    )


@api_bp.post("/feedback")
def feedback() -> tuple[dict[str, object], int]:
    payload = request.get_json(silent=True) or request.form or {}
    check_id = payload.get("check_id")
    is_correct = payload.get("is_correct")
    rating = payload.get("rating")
    comment = payload.get("comment", "")

    if isinstance(check_id, str) and check_id.isdigit():
        check_id = int(check_id)
    if isinstance(rating, str) and rating.isdigit():
        rating = int(rating)
    if isinstance(is_correct, str):
        is_correct = is_correct.lower() in {"true", "1", "yes", "on"}

    if not isinstance(check_id, int) or not isinstance(is_correct, bool):
        return jsonify(error="check_id must be an integer and is_correct must be boolean"), 400
    if rating is not None and not isinstance(rating, int):
        return jsonify(error="rating must be an integer when provided"), 400

    identity = authenticate_api_key(get_bearer_token())
    api_key_id = identity.api_key.id if identity else None
    user_id = identity.user_id if identity else None
    source = "api" if identity else "public"

    try:
        feedback_entry = record_feedback(
            check_id=check_id,
            is_correct=is_correct,
            rating=rating,
            comment=comment,
            source=source,
            user_id=user_id,
            api_key_id=api_key_id,
        )
    except ValueError as exc:
        return jsonify(error=str(exc)), 404

    if request.form:
        return jsonify(feedback_id=feedback_entry.id, submitted=True, message="Feedback recorded"), 201

    return jsonify(feedback_id=feedback_entry.id, submitted=True, message="Feedback recorded"), 201


@api_bp.get("/public/metrics")
def public_metrics() -> tuple[dict[str, object], int]:
    return jsonify(build_transparency_stats()), 200

