from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from .features import build_model_input
from .ingestion import TrainingExample


@dataclass(frozen=True)
class TrainingResult:
    artifact_path: str
    metadata_path: str
    metrics: dict[str, float]
    dataset_size: int


def _prepare_samples(examples: list[TrainingExample]) -> tuple[list[str], list[int]]:
    texts = [build_model_input(example.text) for example in examples]
    labels = [example.label for example in examples]
    return texts, labels


def train_and_save_model(
    examples: list[TrainingExample],
    *,
    artifact_path: str | Path,
    metadata_path: str | Path | None = None,
) -> TrainingResult:
    if len(examples) < 4:
        raise ValueError("At least 4 labeled examples are required to train the model")

    artifact = Path(artifact_path)
    artifact.parent.mkdir(parents=True, exist_ok=True)
    metadata = Path(metadata_path) if metadata_path is not None else artifact.with_suffix(".json")
    metadata.parent.mkdir(parents=True, exist_ok=True)

    texts, labels = _prepare_samples(examples)
    label_counts = Counter(labels)
    if set(label_counts) != {0, 1}:
        raise ValueError("Training data must include both benign (0) and phishing (1) examples; PhishTank alone only supplies phishing URLs")
    class_count = len(label_counts)
    test_count = max(class_count, round(len(examples) * 0.25))
    if test_count >= len(examples):
        x_train, x_test, y_train, y_test = texts, texts, labels, labels
    else:
        stratify = labels if min(label_counts.values()) >= 2 else None
        x_train, x_test, y_train, y_test = train_test_split(
            texts,
            labels,
            test_size=int(test_count),
            random_state=42,
            stratify=stratify,
        )

    pipeline = Pipeline(
        steps=[
            ("vectorizer", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=1)),
            ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
        ]
    )
    pipeline.fit(x_train, y_train)

    predictions = pipeline.predict(x_test)
    metrics = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "precision": float(precision_score(y_test, predictions, zero_division=0)),
        "recall": float(recall_score(y_test, predictions, zero_division=0)),
        "f1": float(f1_score(y_test, predictions, zero_division=0)),
    }

    joblib.dump(pipeline, artifact)
    metadata_payload = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "dataset_size": len(examples),
        "label_counts": {str(label): count for label, count in label_counts.items()},
        "metrics": metrics,
        "sources": sorted({example.source for example in examples}),
    }
    metadata.write_text(json.dumps(metadata_payload, indent=2), encoding="utf-8")

    return TrainingResult(
        artifact_path=str(artifact),
        metadata_path=str(metadata),
        metrics=metrics,
        dataset_size=len(examples),
    )
