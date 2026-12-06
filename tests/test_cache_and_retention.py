import unittest
from datetime import datetime, timedelta, timezone

from phoenix_ai import create_app
from phoenix_ai.models import ApiKey, Check, RateLimitLog, User, VerdictCache, db
from phoenix_ai.services.auth import generate_api_key, hash_api_key, hash_password
from phoenix_ai.security import hash_text, normalize_input
from phoenix_ai.services.cache import get_cached_verdict
from phoenix_ai.services.maintenance import run_retention_cleanup


class CacheAndRetentionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app()
        self.app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
        self.client = self.app.test_client()
        with self.app.app_context():
            db.drop_all()
            db.create_all()
            user = User(email="cache@example.com", password_hash=hash_password("password12345"))
            db.session.add(user)
            db.session.flush()
            self.api_key_value = generate_api_key()
            api_key = ApiKey(user_id=user.id, key_hash=hash_api_key(self.api_key_value))
            db.session.add(api_key)
            db.session.commit()

    def auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key_value}"}

    def test_cache_is_populated_and_reused(self) -> None:
        first = self.client.post(
            "/api/v1/check",
            json={"input": "http://192.168.1.50/login", "type": "url"},
            headers=self.auth_headers(),
        )
        self.assertEqual(first.status_code, 200)

        with self.app.app_context():
            sanitized = normalize_input("http://192.168.1.50/login", "url", limit=self.app.config["MAX_URL_LENGTH"])
            cached = get_cached_verdict("url", hash_text(sanitized.value))
            self.assertIsNotNone(cached)

        second = self.client.post(
            "/api/v1/check",
            json={"input": "http://192.168.1.50/login", "type": "url"},
            headers=self.auth_headers(),
        )
        payload = second.get_json()
        self.assertTrue(payload["cache_hit"])
        self.assertIn("risk_score", payload)
        self.assertFalse(any("__source_status__" in signal for signal in payload["signals"]))

    def test_legacy_cache_entries_are_not_reused_after_scoring_changes(self) -> None:
        with self.app.app_context():
            now = datetime.now(timezone.utc)
            db.session.add(
                VerdictCache(
                    cache_key="url:legacy-hash",
                    input_type="url",
                    input_hash="legacy-hash",
                    verdict="safe",
                    confidence_score=0.15,
                    signals=["old result"],
                    extracted_urls=[],
                    rag_context=[],
                    prompt_injection_flagged=False,
                    cached_at=now,
                    expires_at=now + timedelta(hours=1),
                )
            )
            db.session.commit()

            self.assertIsNone(get_cached_verdict("url", "legacy-hash"))

    def test_retention_cleanup_archives_and_deletes_old_rows(self) -> None:
        with self.app.app_context():
            old_time = datetime.now(timezone.utc) - timedelta(days=40)
            check = Check(
                user_id=None,
                api_key_id=None,
                input_type="url",
                input_hash="hash",
                extracted_urls=[],
                verdict="safe",
                confidence_score=0.1,
                signals=["old"],
                created_at=old_time,
            )
            db.session.add(check)
            db.session.add(
                VerdictCache(
                    cache_key="url:hash",
                    input_type="url",
                    input_hash="hash",
                    verdict="safe",
                    confidence_score=0.1,
                    signals=["old"],
                    extracted_urls=[],
                    rag_context=[],
                    prompt_injection_flagged=False,
                    cached_at=old_time,
                    expires_at=old_time,
                )
            )
            db.session.add(
                RateLimitLog(
                    identifier="api_key:1",
                    endpoint="/api/v1/check",
                    timestamp=old_time,
                )
            )
            db.session.commit()

            result = run_retention_cleanup(retention_days=30)
            self.assertGreaterEqual(result["expired_cache_deleted"], 1)
            self.assertGreaterEqual(result["checks_archived"], 1)
            self.assertGreaterEqual(result["rate_limit_logs_deleted"], 1)


if __name__ == "__main__":
    unittest.main()
