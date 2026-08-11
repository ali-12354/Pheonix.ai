from __future__ import annotations

from typing import Any, cast

from langchain_core.chat_history import BaseChatMessageHistory
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, messages_from_dict, messages_to_dict

from ..extensions import db
from ..models import ChatMessage, ChatSession, utc_now


def _message_to_row_data(message: BaseMessage) -> tuple[str, str, dict[str, Any]]:
    serialized = cast(dict[str, Any], messages_to_dict([message])[0])
    role = str(serialized.get("type", "human"))
    data = cast(dict[str, Any], serialized.get("data", {}))
    content = data.get("content", "")
    if not isinstance(content, str):
        content = str(content)
    return role, content, serialized


def _row_to_message(row: ChatMessage) -> BaseMessage:
    if row.message_metadata:
        return messages_from_dict([cast(dict[str, Any], row.message_metadata)])[0]
    if row.role == "ai":
        return AIMessage(content=str(row.content))
    return HumanMessage(content=str(row.content))


def make_session_title(message: str) -> str:
    compact = " ".join(message.split())
    if not compact:
        return "New chat"
    return compact[:57] + "..." if len(compact) > 60 else compact


def create_chat_session(user_id: int, first_message: str | None = None) -> ChatSession:
    chat_session = ChatSession()
    chat_session.user_id = user_id
    chat_session.title = make_session_title(first_message or "")
    db.session.add(chat_session)
    db.session.flush()
    return chat_session


def get_user_chat_session(user_id: int, session_id: int) -> ChatSession | None:
    return ChatSession.query.filter_by(id=session_id, user_id=user_id).first()


class SQLAlchemyChatMessageHistory(BaseChatMessageHistory):
    """LangChain-compatible chat history persisted in SQLAlchemy."""

    def __init__(self, chat_session: ChatSession):
        self.chat_session = chat_session

    @property
    def messages(self) -> list[BaseMessage]:
        rows = (
            ChatMessage.query.filter_by(session_id=self.chat_session.id)
            .order_by(ChatMessage.created_at.asc(), ChatMessage.id.asc())
            .all()
        )
        return [_row_to_message(row) for row in rows]

    def add_message(self, message: BaseMessage) -> None:
        role, content, metadata = _message_to_row_data(message)
        chat_message = ChatMessage()
        chat_message.session_id = self.chat_session.id
        chat_message.role = role
        chat_message.content = content
        chat_message.message_metadata = metadata
        db.session.add(chat_message)
        self.chat_session.updated_at = utc_now()

    def clear(self) -> None:
        ChatMessage.query.filter_by(session_id=self.chat_session.id).delete()
        self.chat_session.updated_at = utc_now()
