import unittest

from phoenix_ai import create_app
from phoenix_ai.models import ApiKey, Check, User, VerdictFeedback, db
from phoenix_ai.services.auth import generate_api_key, hash_api_key, hash_password


class FeedbackAndTransparencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()
        with self.app.app_context():
            db.drop_all()
            db.create_all()
            user = User(email="feedback@example.com", password_hash=hash_password("password12345"))
            db.session.add(user)
            db.session.flush()
            self.user_id = user.id
            self.api_key_value = generate_api_key()
            api_key = ApiKey(user_id=user.id, key_hash=hash_api_key(self.api_key_value), tier="paid")
            db.session.add(api_key)
            db.session.commit()

    def auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key_value}"}

    def test_feedback_recording_and_metrics(self) -> None:
        check_response = self.client.post(
            "/api/v1/check",
            json={"input": "http://192.168.1.50/login", "type": "url"},
            headers=self.auth_headers(),
        )
        check_id = check_response.get_json()["check_id"]

        feedback_response = self.client.post(
            "/api/v1/feedback",
            json={"check_id": check_id, "is_correct": True, "rating": 5, "comment": "Accurate"},
        )
        self.assertEqual(feedback_response.status_code, 201)

        with self.app.app_context():
            feedback = VerdictFeedback.query.filter_by(check_id=check_id).first()
            self.assertIsNotNone(feedback)
            self.assertTrue(feedback.is_correct)

        metrics_response = self.client.get("/api/v1/public/metrics")
        self.assertEqual(metrics_response.status_code, 200)
        self.assertGreaterEqual(metrics_response.get_json()["total_checks"], 1)

        transparency_response = self.client.get("/transparency")
        self.assertEqual(transparency_response.status_code, 200)
        self.assertIn(b"Understand Your Security Results", transparency_response.data)
        self.assertIn(b"Suspicious URLs", transparency_response.data)
        self.assertIn(b"Live safety metrics", transparency_response.data)

        self.client.post(
            "/auth/login",
            data={"email": "feedback@example.com", "password": "password12345"},
            follow_redirects=True,
        )
        chat_response = self.client.post(
            "/chat",
            data={"message": "http://192.168.1.50/login", "type": "url"},
            follow_redirects=True,
        )
        self.assertEqual(chat_response.status_code, 200)
        self.assertIn(b"Was this verdict correct?", chat_response.data)


if __name__ == "__main__":
    unittest.main()
