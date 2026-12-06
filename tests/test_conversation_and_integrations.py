import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from flask import Flask

from phoenix_ai.ml import ingestion
from phoenix_ai.services.chat_assistant import generate_chat_reply
from phoenix_ai.routes.chat import _prepare_scan_input
from phoenix_ai.services.checker import analyze_submission
from phoenix_ai.services.google_safe_browsing import GoogleSafeBrowsingLookup, lookup_url as lookup_google_safe_browsing
from phoenix_ai.services.intents import detect_conversation_intent, should_scan_message
from phoenix_ai.services.checker import _blend_with_google_safe_browsing, _blend_with_virustotal
from phoenix_ai.services.virustotal import VirusTotalLookup, lookup_url_report


class ConversationAndIntegrationTests(unittest.TestCase):
    def test_auto_mode_routes_questions_to_chat_and_submissions_to_scan(self) -> None:
        self.assertEqual(detect_conversation_intent("Hello!"), "greeting")
        self.assertFalse(should_scan_message("How do I protect my phone?", "auto"))
        self.assertFalse(should_scan_message("What is phishing?", "auto"))
        self.assertTrue(should_scan_message("Please analyze this email", "auto"))
        self.assertTrue(should_scan_message("Urgent: verify your account now", "auto"))
        self.assertTrue(should_scan_message("What is this? https://example.com", "auto"))
        self.assertTrue(should_scan_message("hello", "url"))

    def test_auto_chat_extracts_urls_before_scoring_instruction_text(self) -> None:
        self.assertEqual(
            _prepare_scan_input(
                "Please check the login page: https://example.com/login",
                "auto",
            ),
            ("https://example.com/login", "url"),
        )
        self.assertEqual(
            _prepare_scan_input(
                "Check these: https://one.example/ https://two.example/",
                "auto",
            ),
            ("https://one.example/\nhttps://two.example/", "email"),
        )

    def test_general_chat_uses_configured_groq_model(self) -> None:
        app = Flask(__name__)
        app.config.update(GROQ_API_KEY="configured-for-test", GROQ_MODEL_NAME="test-model")
        fake_model = Mock()
        fake_model.invoke.return_value = SimpleNamespace(content="A friendly answer.")
        with app.app_context(), patch("phoenix_ai.services.chat_assistant.ChatGroq", return_value=fake_model):
            answer = generate_chat_reply("What is phishing?")
        self.assertEqual(answer, "A friendly answer.")
        fake_model.invoke.assert_called_once()

    def test_general_chat_logs_provider_status_and_returns_safe_fallback(self) -> None:
        class ProviderError(Exception):
            status_code = 401

        app = Flask(__name__)
        app.config.update(GROQ_API_KEY="configured-for-test", GROQ_MODEL_NAME="test-model")
        with app.app_context(), patch(
            "phoenix_ai.services.chat_assistant.ChatGroq",
            side_effect=ProviderError("provider response details"),
        ):
            with self.assertLogs(app.logger.name, level="WARNING") as captured:
                answer = generate_chat_reply("What is phishing?")

        self.assertIn("HTTP 401", captured.output[0])
        self.assertNotIn("provider response details", captured.output[0])
        self.assertIn("don't want to guess", answer)

    @patch("phoenix_ai.services.virustotal.requests.get")
    def test_virustotal_report_parses_detection_counts(self, mock_get) -> None:
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {
            "data": {"attributes": {"last_analysis_stats": {
                "malicious": 4, "suspicious": 1, "harmless": 20, "undetected": 10,
            }}}
        }
        report = lookup_url_report("https://example.com/", "test-key")
        self.assertEqual(report.status, "report")
        self.assertEqual((report.malicious, report.suspicious, report.harmless, report.undetected), (4, 1, 20, 10))
        self.assertEqual(mock_get.call_args.kwargs["headers"]["x-apikey"], "test-key")

    @patch("phoenix_ai.services.checker.lookup_url_report")
    def test_virustotal_detection_changes_scan_risk(self, mock_lookup) -> None:
        app = Flask(__name__)
        app.config.update(TESTING=False, VIRUSTOTAL_API_KEY="test-key")
        mock_lookup.return_value = VirusTotalLookup(status="report", malicious=3, harmless=7)
        with app.app_context():
            score, signals, diagnostics, confirmed, assessed = _blend_with_virustotal(
            "https://sample-validation-42.com/", "url", 0.1
            )
        self.assertEqual(score, 0.75)
        self.assertTrue(any("VirusTotal report" in signal for signal in signals))
        self.assertFalse(diagnostics)
        self.assertTrue(confirmed)
        self.assertTrue(assessed)

    @patch("phoenix_ai.services.checker.lookup_url_report")
    def test_empty_virustotal_report_is_not_counted_as_an_assessment(self, mock_lookup) -> None:
        app = Flask(__name__)
        app.config.update(TESTING=False, VIRUSTOTAL_API_KEY="test-key")
        mock_lookup.return_value = VirusTotalLookup(status="report")
        with app.app_context():
            score, signals, diagnostics, confirmed, assessed = _blend_with_virustotal(
                "https://sample-validation-42.com/", "url", 0.0
            )
        self.assertEqual(score, 0.0)
        self.assertFalse(signals)
        self.assertTrue(any("empty report" in item for item in diagnostics))
        self.assertFalse(confirmed)
        self.assertFalse(assessed)

    @patch("phoenix_ai.services.google_safe_browsing.requests.get")
    def test_google_safe_browsing_v5_parses_threat_matches(self, mock_get) -> None:
        mock_get.return_value.status_code = 200
        mock_get.return_value.json.return_value = {
            "threats": [{"url": "https://bad.example/", "threatTypes": ["SOCIAL_ENGINEERING"]}]
        }
        result = lookup_google_safe_browsing("https://bad.example/", "test-key")
        self.assertEqual(result.status, "match")
        self.assertEqual(result.threat_types, ("SOCIAL_ENGINEERING",))
        self.assertEqual(mock_get.call_args.kwargs["headers"]["x-goog-api-key"], "test-key")

    @patch("phoenix_ai.services.checker.lookup_google_safe_browsing")
    def test_google_safe_browsing_match_increases_scan_risk(self, mock_lookup) -> None:
        app = Flask(__name__)
        app.config.update(TESTING=False, GOOGLE_SAFE_BROWSING_API_KEY="test-key")
        mock_lookup.return_value = GoogleSafeBrowsingLookup(status="match", threat_types=("MALWARE",))
        with app.app_context():
            score, signals, diagnostics, confirmed, assessed = _blend_with_google_safe_browsing(
                "https://sample-validation-42.com/", "url", 0.1
            )
        self.assertEqual(score, 0.8)
        self.assertTrue(any("Google Safe Browsing reports" in signal for signal in signals))
        self.assertFalse(diagnostics)
        self.assertTrue(confirmed)
        self.assertTrue(assessed)

    @patch("phoenix_ai.services.checker.retrieve_supporting_context")
    @patch("phoenix_ai.services.checker.predict_risk", return_value=None)
    @patch("phoenix_ai.services.checker.lookup_url_report")
    @patch("phoenix_ai.services.checker.lookup_google_safe_browsing")
    def test_unavailable_providers_are_diagnostics_and_make_low_evidence_inconclusive(
        self,
        mock_google,
        mock_virustotal,
        _,
        mock_retrieval,
    ) -> None:
        app = Flask(__name__)
        app.config.update(
            TESTING=False,
            VIRUSTOTAL_API_KEY="test-key",
            GOOGLE_SAFE_BROWSING_API_KEY="test-key",
        )
        mock_google.return_value = GoogleSafeBrowsingLookup(status="unauthorized")
        mock_virustotal.return_value = VirusTotalLookup(status="unauthorized")
        mock_retrieval.return_value = SimpleNamespace(documents=[])

        with app.app_context():
            result = analyze_submission(
                "https://sample-validation-42.com/",
                "url",
                url_limit=2048,
                text_limit=10000,
            )

        self.assertEqual(result.verdict, "inconclusive")
        self.assertEqual(result.risk_score, 0)
        self.assertFalse(any("rejected" in signal.lower() for signal in result.signals))
        self.assertTrue(any("VirusTotal rejected" in item for item in result.diagnostics))
        self.assertTrue(any("Google Safe Browsing rejected" in item for item in result.diagnostics))

    @patch("phoenix_ai.services.checker.retrieve_supporting_context")
    @patch("phoenix_ai.services.checker.predict_risk", return_value=None)
    @patch("phoenix_ai.services.checker.lookup_url_report")
    @patch("phoenix_ai.services.checker.lookup_google_safe_browsing")
    def test_reserved_test_domains_are_not_sent_to_reputation_providers(
        self,
        mock_google,
        mock_virustotal,
        _,
        mock_retrieval,
    ) -> None:
        app = Flask(__name__)
        app.config.update(
            TESTING=False,
            VIRUSTOTAL_API_KEY="test-key",
            GOOGLE_SAFE_BROWSING_API_KEY="test-key",
        )
        mock_retrieval.return_value = SimpleNamespace(documents=[])

        with app.app_context():
            result = analyze_submission(
                "https://sample.test/",
                "url",
                url_limit=2048,
                text_limit=10000,
            )

        self.assertEqual(result.verdict, "inconclusive")
        self.assertTrue(any("reserved test or non-public destination" in item for item in result.signals))
        self.assertEqual(len(result.diagnostics), 3)
        mock_google.assert_not_called()
        mock_virustotal.assert_not_called()

    @patch("phoenix_ai.ml.ingestion.load_dataset")
    def test_huggingface_loader_uses_balanced_default_config(self, mock_load_dataset) -> None:
        mock_load_dataset.return_value = [
            {"text": "https://bad.example/login", "label": 1},
            {"text": "https://good.example/", "label": 0},
        ]
        examples = ingestion.load_huggingface_ealvaradob()
        self.assertEqual([example.label for example in examples], [1, 0])
        self.assertEqual(mock_load_dataset.call_args.kwargs["name"], "combined_reduced")
        self.assertTrue(mock_load_dataset.call_args.kwargs["trust_remote_code"])


if __name__ == "__main__":
    unittest.main()
