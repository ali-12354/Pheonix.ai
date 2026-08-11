import unittest
from unittest.mock import patch

from phoenix_ai import create_app
from phoenix_ai.models import ChatMessage, ChatSession, User, db
from phoenix_ai.services.auth import hash_password


class ChatHistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()
        with self.app.app_context():
            db.drop_all()
            db.create_all()
            user = User(email="chat@example.com", password_hash=hash_password("password12345"))
            db.session.add(user)
            db.session.commit()
            self.user_id = user.id

        self.client.post(
            "/auth/login",
            data={"email": "chat@example.com", "password": "password12345"},
            follow_redirects=True,
        )

    @patch("phoenix_ai.services.synthesis.ChatGroq", None)
    def test_authenticated_chat_is_saved_and_loaded_for_sidebar(self) -> None:
        response = self.client.post(
            "/chat/analyze",
            json={"message": "http://192.168.1.50/login", "type": "url"},
        )
        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertIn("session", payload)

        session_id = payload["session"]["id"]
        with self.app.app_context():
            chat_session = ChatSession.query.filter_by(id=session_id, user_id=self.user_id).first()
            self.assertIsNotNone(chat_session)
            self.assertEqual(ChatMessage.query.filter_by(session_id=session_id).count(), 2)

        sessions_response = self.client.get("/chat/sessions")
        self.assertEqual(sessions_response.status_code, 200)
        sessions_payload = sessions_response.get_json()
        self.assertEqual(sessions_payload["sessions"][0]["id"], session_id)

        detail_response = self.client.get(f"/chat/sessions/{session_id}")
        self.assertEqual(detail_response.status_code, 200)
        detail_payload = detail_response.get_json()
        self.assertEqual([message["role"] for message in detail_payload["messages"]], ["user", "assistant"])
        self.assertIn(
            "phoenix_verdict",
            detail_payload["messages"][1]["metadata"]["data"]["additional_kwargs"],
        )


if __name__ == "__main__":
    unittest.main()
