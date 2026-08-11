import unittest
from unittest.mock import Mock, patch

from phoenix_ai import create_app
from phoenix_ai.models import ApiKey, User, WebhookSubscription, db
from phoenix_ai.services.auth import generate_api_key, hash_api_key, hash_password


class WebhookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()
        with self.app.app_context():
            db.drop_all()
            db.create_all()
            user = User(email="paid@example.com", password_hash=hash_password("password12345"))
            db.session.add(user)
            db.session.flush()
            self.user_id = user.id
            self.api_key_value = generate_api_key()
            self.api_key = ApiKey(user_id=user.id, key_hash=hash_api_key(self.api_key_value), tier="paid")
            db.session.add(self.api_key)
            db.session.commit()

    def auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key_value}"}

    def test_paid_webhook_lifecycle_and_delivery(self) -> None:
        create_response = self.client.post(
            "/api/v1/webhooks",
            json={"target_url": "https://example.com/webhook", "event_type": "analysis.completed"},
            headers=self.auth_headers(),
        )
        self.assertEqual(create_response.status_code, 201)
        secret = create_response.get_json()["secret"]
        self.assertTrue(secret)

        list_response = self.client.get("/api/v1/webhooks", headers=self.auth_headers())
        self.assertEqual(list_response.status_code, 200)
        self.assertEqual(len(list_response.get_json()["webhooks"]), 1)

        with patch("phoenix_ai.services.webhooks.requests.post") as mock_post:
            mock_post.return_value = Mock(status_code=200, text="ok")
            check_response = self.client.post(
                "/api/v1/check",
                json={"input": "http://192.168.1.50/login", "type": "url"},
                headers=self.auth_headers(),
            )
            payload = check_response.get_json()
            self.assertEqual(check_response.status_code, 200)
            self.assertEqual(payload["webhook_delivery"]["attempted"], 1)
            self.assertEqual(payload["webhook_delivery"]["delivered"], 1)

        with self.app.app_context():
            subscription = WebhookSubscription.query.filter_by(user_id=self.user_id).first()
            self.assertIsNotNone(subscription)
            disable_response = self.client.delete(f"/api/v1/webhooks/{subscription.id}", headers=self.auth_headers())
            self.assertEqual(disable_response.status_code, 200)
            db.session.refresh(subscription)
            self.assertFalse(subscription.active)


if __name__ == "__main__":
    unittest.main()
