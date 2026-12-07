import tempfile
import unittest
from pathlib import Path

from phoenix_ai.ml.features import MAX_MODEL_INPUT_CHARS, build_model_input, extract_signal_features
from phoenix_ai.ml.ingestion import TrainingExample, merge_training_sources
from phoenix_ai.ml.runtime import predict_risk
from phoenix_ai.ml.training import train_and_save_model


class MLPipelineTests(unittest.TestCase):
    def test_feature_builder_captures_url_signals(self) -> None:
        features = extract_signal_features("http://192.168.1.50/login verify your account")
        self.assertEqual(features.url_count, 1)
        self.assertEqual(features.has_http, 1)
        self.assertEqual(features.has_ip_host, 1)
        self.assertGreaterEqual(features.keyword_hits, 1)
        self.assertIn("HAS_IP_HOST_1", build_model_input("http://192.168.1.50/login"))

    def test_model_input_truncates_oversized_dataset_rows(self) -> None:
        model_input = build_model_input("a" * MAX_MODEL_INPUT_CHARS + "TAIL_NOT_INCLUDED")

        self.assertNotIn("TAIL_NOT_INCLUDED", model_input)
        self.assertIn("TEXT_LEN_40", model_input)

    def test_model_training_and_runtime_prediction(self) -> None:
        samples = merge_training_sources(
            [
                TrainingExample(text="https://example.com/reset your password", label=1, source="synthetic"),
                TrainingExample(text="http://192.168.1.50/login", label=1, source="synthetic"),
                TrainingExample(text="Welcome to the company portal", label=0, source="synthetic"),
                TrainingExample(text="https://docs.python.org/3/", label=0, source="synthetic"),
            ]
        )

        with tempfile.TemporaryDirectory() as temp_dir:
            artifact_path = Path(temp_dir) / "phishing_model.joblib"
            metadata_path = Path(temp_dir) / "phishing_model.json"
            result = train_and_save_model(samples, artifact_path=artifact_path, metadata_path=metadata_path)

            self.assertTrue(artifact_path.exists())
            self.assertTrue(metadata_path.exists())
            self.assertGreaterEqual(result.metrics["accuracy"], 0.0)

            prediction = predict_risk("http://192.168.1.50/login", artifact_path=artifact_path)
            self.assertIsNotNone(prediction)
            self.assertGreaterEqual(prediction.probability, 0.45)


if __name__ == "__main__":
    unittest.main()
