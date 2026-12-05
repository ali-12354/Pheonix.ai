import unittest

from phoenix_ai import create_app
from phoenix_ai.models import ApiKey, ChatSession, Check, FlaggedForReview, User, db
from phoenix_ai.services.auth import generate_api_key, hash_api_key, hash_password


class CheckerApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()
        with self.app.app_context():
            db.drop_all()
            db.create_all()
            user = User(email="tester@example.com", password_hash=hash_password("password123"))
            db.session.add(user)
            db.session.flush()
            self.api_key_value = generate_api_key()
            api_key = ApiKey(user_id=user.id, key_hash=hash_api_key(self.api_key_value))
            db.session.add(api_key)
            db.session.commit()

    def auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key_value}"}

    def test_url_check_flags_suspicious_url(self) -> None:
        response = self.client.post(
            "/api/v1/check",
            json={"input": "http://192.168.1.50/login", "type": "url"},
            headers=self.auth_headers(),
        )

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["verdict"], "malicious")
        self.assertTrue(any("IP address" in signal for signal in payload["signals"]))
        self.assertIn("rag_context", payload)

    def test_email_check_extracts_urls(self) -> None:
        response = self.client.post(
            "/api/v1/check",
            json={"input": "Please verify your account at https://example.com/reset", "type": "email"},
            headers=self.auth_headers(),
        )

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertIn("https://example.com/reset", payload["extracted_urls"])
        self.assertIn("Suspicious language detected", payload["explanation"])

    def test_invalid_url_scheme_is_rejected(self) -> None:
        response = self.client.post(
            "/api/v1/check",
            json={"input": "javascript:alert(1)", "type": "url"},
            headers=self.auth_headers(),
        )

        self.assertEqual(response.status_code, 400)
        payload = response.get_json()
        self.assertIn("Only http and https URLs are allowed", payload["error"])

    def test_usage_and_history_require_auth(self) -> None:
        self.assertEqual(self.client.get("/api/v1/usage").status_code, 401)
        self.assertEqual(self.client.get("/api/v1/history").status_code, 401)

    def test_home_requires_login_and_login_opens_chat(self) -> None:
        response = self.client.get("/", follow_redirects=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'<body class="auth-page-body">', response.data)
        self.assertIn(b"Welcome back.", response.data)

        login_response = self.client.post(
            "/auth/login",
            data={"email": "tester@example.com", "password": "password123"},
            follow_redirects=True,
        )
        self.assertEqual(login_response.status_code, 200)
        self.assertIn(b"What would you like to check today?", login_response.data)
        self.assertIn(b"Security Assistant", login_response.data)
        self.assertIn(b"Message Phoenix about a suspicious link or message", login_response.data)
        self.assertIn(b'id="chatStatus" aria-live="polite"', login_response.data)
        self.assertIn(b'class="flash success" role="status"', login_response.data)
        self.assertIn(b'class="flash-icon success"', login_response.data)
        self.assertIn(b'data-dismiss-after="3000"', login_response.data)

    def test_usage_and_history_return_data(self) -> None:
        self.client.post(
            "/api/v1/check",
            json={"input": "http://192.168.1.50/login", "type": "url"},
            headers=self.auth_headers(),
        )

        usage = self.client.get("/api/v1/usage", headers=self.auth_headers())
        history = self.client.get("/api/v1/history", headers=self.auth_headers())

        self.assertEqual(usage.status_code, 200)
        self.assertGreaterEqual(usage.get_json()["checks_used"], 1)
        self.assertEqual(history.status_code, 200)
        self.assertGreaterEqual(len(history.get_json()["history"]), 1)

    def test_registration_login_and_api_key_management(self) -> None:
        register_page = self.client.get("/auth/register")
        self.assertEqual(register_page.status_code, 200)
        self.assertIn(b'<body class="auth-page-body">', register_page.data)

        register_response = self.client.post(
            "/auth/register",
            data={"email": "newuser@example.com", "password": "password12345"},
            follow_redirects=True,
        )

        self.assertEqual(register_response.status_code, 200)
        self.assertIn(b"What would you like to check today?", register_response.data)

        self.client.post("/auth/logout", follow_redirects=True)

        login_response = self.client.post(
            "/auth/login",
            data={"email": "newuser@example.com", "password": "password12345"},
            follow_redirects=True,
        )

        self.assertEqual(login_response.status_code, 200)
        self.assertIn(b"What would you like to check today?", login_response.data)

        dashboard_response = self.client.get("/dashboard")
        self.assertEqual(dashboard_response.status_code, 200)
        self.assertIn(b"Your Security Overview", dashboard_response.data)

        with self.app.app_context():
            user = User.query.filter_by(email="newuser@example.com").first()
            check = Check(
                user_id=user.id,
                input_type="url",
                input_hash="dashboard-test-hash",
                verdict="suspicious",
                confidence_score=0.84,
                signals=["URL does not use HTTPS"],
            )
            chat_session = ChatSession(user_id=user.id, title="Invoice link check")
            db.session.add_all([check, chat_session])
            db.session.commit()
            chat_session_id = chat_session.id

        dashboard_response = self.client.get("/dashboard")
        self.assertIn(b"1", dashboard_response.data)
        self.assertIn(b"URL analysis", dashboard_response.data)
        self.assertIn(b"84%", dashboard_response.data)
        self.assertIn(b"Invoice link check", dashboard_response.data)
        self.assertIn(f'href="/?session_id={chat_session_id}"'.encode(), dashboard_response.data)

        create_key_response = self.client.post("/auth/api-keys/create", follow_redirects=True)
        self.assertEqual(create_key_response.status_code, 200)
        self.assertIn(b"Copy this key now.", create_key_response.data)
        self.assertIn(b"Your Security Overview", create_key_response.data)

        with self.app.app_context():
            api_key = ApiKey.query.filter_by(user_id=User.query.filter_by(email="newuser@example.com").first().id).first()
            self.assertIsNotNone(api_key)
            self.assertFalse(api_key.revoked)

            revoke_response = self.client.post(f"/auth/api-keys/{api_key.id}/revoke", follow_redirects=True)
            self.assertEqual(revoke_response.status_code, 200)

            db.session.refresh(api_key)
            self.assertTrue(api_key.revoked)

    def test_admin_dashboard_and_review_flow(self) -> None:
        with self.app.app_context():
            admin = User(email="admin@example.com", password_hash=hash_password("password12345"), role="admin")
            db.session.add(admin)
            db.session.commit()

        check_response = self.client.post(
            "/api/v1/check",
            json={"input": "http://192.168.1.50/login", "type": "url"},
            headers=self.auth_headers(),
        )
        check_id = check_response.get_json()["check_id"]

        self.client.post("/auth/login", data={"email": "admin@example.com", "password": "password12345"}, follow_redirects=True)

        admin_response = self.client.get("/admin")
        self.assertEqual(admin_response.status_code, 200)
        self.assertIn(b"API keys", admin_response.data)
        self.assertIn(b"tester@example.com", admin_response.data)

        flag_response = self.client.post(f"/admin/flag/{check_id}", data={"reason": "Needs manual review"}, follow_redirects=True)
        self.assertEqual(flag_response.status_code, 200)

        with self.app.app_context():
            flagged = FlaggedForReview.query.filter_by(check_id=check_id).first()
            self.assertIsNotNone(flagged)
            self.assertFalse(flagged.reviewed)

        review_response = self.client.post(f"/admin/review/{flagged.id}", data={"admin_notes": "Reviewed"}, follow_redirects=True)
        self.assertEqual(review_response.status_code, 200)

        with self.app.app_context():
            updated_flag = FlaggedForReview.query.filter_by(id=flagged.id).first()
            self.assertIsNotNone(updated_flag)
            self.assertTrue(updated_flag.reviewed)


if __name__ == "__main__":
    unittest.main()
