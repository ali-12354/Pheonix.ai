from __future__ import annotations

from typing import cast, Literal

from flask import Blueprint, current_app, jsonify, render_template, request, session
from flask_login import current_user, login_required
from langchain_core.messages import AIMessage, HumanMessage

from ..extensions import db
from ..models import ChatMessage, ChatSession
from ..services.cache import get_cached_verdict, store_cached_verdict
from ..services.chat_history import SQLAlchemyChatMessageHistory, create_chat_session, get_user_chat_session, make_session_title
from ..services.pipeline import persist_check
from ..services.checker import analyze_submission, extract_urls_from_text, make_result_from_cached_verdict
from ..services.chat_assistant import generate_chat_reply
from ..services.intents import detect_conversation_intent, should_scan_message
from ..services.synthesis import synthesize_verdict
from ..security import hash_text, normalize_input

chat_bp = Blueprint("chat", __name__, url_prefix="/chat")


def _resolve_input_type(message: str, requested_type: str) -> str:
    if requested_type in {"url", "email"}:
        return requested_type
    stripped = message.strip()
    if stripped.lower().startswith(("http://", "https://")) and len(stripped.split()) == 1:
        return "url"
    return "email"


def _is_follow_up(message: str) -> bool:
    lowered = message.lower()
    follow_up_terms = ("why", "what should", "explain", "details", "recommend", "action", "safe", "what", "how", "tell", "mean", "should")
    return not extract_urls_from_text(message) and any(term in lowered for term in follow_up_terms)


def _greeting_response(message: str) -> str | None:
    intent = detect_conversation_intent(message)
    if intent is None or extract_urls_from_text(message):
        return None
    if intent == "thanks":
        return "You're welcome! Paste a link, email, or message whenever you'd like me to check it."
    return "I'm doing well, thanks for asking! If you have a suspicious link, email, or message, send it over and I'll check it for you."


def _serialize_response(*, result, synthesis, check_id: int | None, cache_hit: bool = False, follow_up: bool = False) -> dict[str, object]:
    return {
        "check_id": check_id,
        "verdict": result.verdict,
        "confidence_score": result.confidence_score,
        "confidence_summary": synthesis.confidence_summary,
        "explanation": synthesis.explanation,
        "recommended_action": synthesis.recommended_action,
        "signals": result.signals,
        "extracted_urls": result.extracted_urls,
        "rag_context": result.rag_context,
        "prompt_injection_flagged": result.prompt_injection_flagged,
        "used_llm": synthesis.used_llm,
        "cache_hit": cache_hit,
        "follow_up": follow_up,
    }


def _serialize_chat_session(chat_session: ChatSession) -> dict[str, object]:
    return {
        "id": chat_session.id,
        "title": chat_session.title,
        "created_at": chat_session.created_at.isoformat() if chat_session.created_at else None,
        "updated_at": chat_session.updated_at.isoformat() if chat_session.updated_at else None,
    }


def _serialize_chat_message(message: ChatMessage) -> dict[str, object]:
    return {
        "id": message.id,
        "role": "assistant" if message.role in {"ai", "assistant"} else "user",
        "content": message.content,
        "metadata": message.message_metadata or {},
        "created_at": message.created_at.isoformat() if message.created_at else None,
    }


@chat_bp.get("")
@login_required
def chat_home() -> str:
    return render_template("chat.html", footer_text="Developed by Ali Haroon CEO & Co-Founder of Pheonixtech.ai")


@chat_bp.get("/sessions")
@login_required
def chat_sessions():
    user_sessions = ChatSession.query.filter_by(user_id=current_user.id).order_by(ChatSession.updated_at.desc()).all()
    return jsonify(sessions=[_serialize_chat_session(chat_session) for chat_session in user_sessions]), 200


@chat_bp.post("/sessions")
@login_required
def chat_create_session():
    chat_session = create_chat_session(current_user.id)
    db.session.commit()
    return jsonify(session=_serialize_chat_session(chat_session)), 201


@chat_bp.get("/sessions/<int:session_id>")
@login_required
def chat_session_detail(session_id: int):
    chat_session = get_user_chat_session(current_user.id, session_id)
    if chat_session is None:
        return jsonify(error="Chat session not found."), 404

    messages = ChatMessage.query.filter_by(session_id=chat_session.id).order_by(ChatMessage.created_at.asc(), ChatMessage.id.asc()).all()
    return jsonify(session=_serialize_chat_session(chat_session), messages=[_serialize_chat_message(message) for message in messages]), 200


@chat_bp.post("/analyze")
@login_required
def chat_analyze():
    payload = request.get_json(silent=True) or {}
    message = payload.get("message", "")
    requested_type = payload.get("type", "auto")
    session_id = payload.get("session_id")

    if not isinstance(message, str) or not isinstance(requested_type, str):
        return jsonify(error="message and type must be strings"), 400

    if not message.strip():
        return jsonify(error="Please paste a URL, email, or suspicious message first."), 400

    chat_session = None
    history = None
    if current_user.is_authenticated:
        if session_id in (None, ""):
            chat_session = create_chat_session(current_user.id, message)
        else:
            try:
                chat_session = get_user_chat_session(current_user.id, int(session_id))
            except (TypeError, ValueError):
                return jsonify(error="session_id must be a valid chat session id"), 400
            if chat_session is None:
                return jsonify(error="Chat session not found."), 404
        history = SQLAlchemyChatMessageHistory(chat_session)

    previous_messages = history.messages if history is not None else []
    conversational_reply = _greeting_response(message)
    if conversational_reply is not None:
        session.pop("last_phoenix_result", None)
        response = {"conversation": True, "message": conversational_reply}
        if history is not None and chat_session is not None:
            if chat_session.title == "New chat":
                chat_session.title = make_session_title(message)
            history.add_message(HumanMessage(content=message))
            history.add_message(AIMessage(content=conversational_reply, additional_kwargs={"phoenix_conversation": True}))
            db.session.commit()
            response["session"] = _serialize_chat_session(chat_session)
        return jsonify(response), 200

    if not should_scan_message(message, requested_type):
        conversational_reply = generate_chat_reply(message, previous_messages)
        session.pop("last_phoenix_result", None)
        response = {"conversation": True, "message": conversational_reply}
        if history is not None and chat_session is not None:
            if chat_session.title == "New chat":
                chat_session.title = make_session_title(message)
            history.add_message(HumanMessage(content=message))
            history.add_message(AIMessage(content=conversational_reply, additional_kwargs={"phoenix_conversation": True}))
            db.session.commit()
            response["session"] = _serialize_chat_session(chat_session)
        return jsonify(response), 200

    previous_assistant_message = next(
        (item for item in reversed(previous_messages) if isinstance(item, AIMessage)),
        None,
    )
    has_previous_verdict = bool(
        previous_assistant_message
        and previous_assistant_message.additional_kwargs.get("phoenix_verdict")
    ) or bool((session.get("last_phoenix_result") or {}).get("check_id"))
    follow_up = bool(_is_follow_up(message) and has_previous_verdict)

    input_type = cast(Literal["url", "email"], _resolve_input_type(message, requested_type))
    cache_hit = False

    try:
        normalized_input = normalize_input(
            message,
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
                input_type=input_type,
            )
            cache_hit = True
        else:
            result = analyze_submission(
                message,
                input_type,
                url_limit=current_app.config["MAX_URL_LENGTH"],
                text_limit=current_app.config["MAX_TEXT_LENGTH"],
            )
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    if follow_up:
        synthesis = synthesize_verdict(
            input_text=result.normalized_input,
            verdict=result.verdict,
            confidence_score=result.confidence_score,
            signals=result.signals,
            rag_context=result.rag_context,
            is_follow_up=True,
            user_question=message,
        )
    else:
        synthesis = synthesize_verdict(
            input_text=result.normalized_input,
            verdict=result.verdict,
            confidence_score=result.confidence_score,
            signals=result.signals,
            rag_context=result.rag_context,
        )

    persisted_check = persist_check(
        user_id=current_user.id if current_user.is_authenticated else None,
        api_key_id=None,
        input_type=input_type,
        result=result,
    )

    if not cache_hit:
        store_cached_verdict(
            input_type=input_type,
            input_hash=result.input_hash,
            verdict=result.verdict,
            confidence_score=result.confidence_score,
            signals=result.signals,
            extracted_urls=result.extracted_urls,
            rag_context=result.rag_context,
            prompt_injection_flagged=result.prompt_injection_flagged,
            ttl_seconds=(
                min(current_app.config["CACHE_TTL_SECONDS"], 1800)
                if current_app.config.get("GOOGLE_SAFE_BROWSING_API_KEY")
                else current_app.config["CACHE_TTL_SECONDS"]
            ),
        )

    response = _serialize_response(result=result, synthesis=synthesis, check_id=persisted_check.id, cache_hit=cache_hit, follow_up=follow_up)
    if history is not None and chat_session is not None:
        if chat_session.title == "New chat":
            chat_session.title = make_session_title(message)
        history.add_message(HumanMessage(content=message))
        history.add_message(AIMessage(content=str(response["explanation"]), additional_kwargs={"phoenix_verdict": response}))
        db.session.commit()
        response["session"] = _serialize_chat_session(chat_session)

    session["last_phoenix_result"] = response
    return jsonify(response), 200


@chat_bp.post("")
@login_required
def chat_submit() -> str:
    user_input = request.form.get("message", "")
    input_type = request.form.get("type", "email")
    result = analyze_submission(
        user_input,
        input_type,
        url_limit=current_app.config["MAX_URL_LENGTH"],
        text_limit=current_app.config["MAX_TEXT_LENGTH"],
    )
    synthesis = synthesize_verdict(
        input_text=result.normalized_input,
        verdict=result.verdict,
        confidence_score=result.confidence_score,
        signals=result.signals,
        rag_context=result.rag_context,
    )

    persisted_check = persist_check(
        user_id=current_user.id if current_user.is_authenticated else None,
        api_key_id=None,
        input_type=input_type,
        result=result,
    )

    return render_template(
        "chat.html",
        footer_text="Developed by Ali Haroon CEO & Co-Founder of Pheonixtech.ai",
        last_user_message=user_input,
        result=result,
        synthesis=synthesis,
        check_id=persisted_check.id,
        user_name=current_user.email if current_user.is_authenticated else "Guest",
    )
