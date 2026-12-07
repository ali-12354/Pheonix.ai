from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import joblib
import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from .features import build_model_input
from .ingestion import TrainingExample

TRAINING_BATCH_SIZE = 512
TRAINING_EPOCHS = 2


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
    progress_callback: Callable[[str], None] | None = None,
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

    vectorizer = HashingVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        n_features=2**18,
        alternate_sign=False,
        dtype=np.float32,
    )
    training_counts = Counter(y_train)
    class_weight = {
        label: len(y_train) / (2 * count)
        for label, count in training_counts.items()
    }
    classifier = SGDClassifier(
        loss="log_loss",
        alpha=1e-5,
        class_weight=class_weight,
        random_state=42,
    )
    rng = np.random.default_rng(42)
    training_indices = np.arange(len(x_train))
    classes = np.array([0, 1])
    if len(training_indices) <= TRAINING_BATCH_SIZE:
        classifier.fit(vectorizer.transform(x_train), y_train)
    else:
        first_batch = True
        for epoch in range(TRAINING_EPOCHS):
            if progress_callback is not None:
                progress_callback(f"Training epoch {epoch + 1}/{TRAINING_EPOCHS}...")
            rng.shuffle(training_indices)
            for start in range(0, len(training_indices), TRAINING_BATCH_SIZE):
                batch_indices = training_indices[start : start + TRAINING_BATCH_SIZE]
                batch_texts = [x_train[index] for index in batch_indices]
                batch_labels = [y_train[index] for index in batch_indices]
                classifier.partial_fit(
                    vectorizer.transform(batch_texts),
                    batch_labels,
                    classes=classes if first_batch else None,
                )
                first_batch = False

    pipeline = Pipeline(
        steps=[
            ("vectorizer", vectorizer),
            ("classifier", classifier),
        ]
    )

    predictions: list[int] = []
    for start in range(0, len(x_test), TRAINING_BATCH_SIZE):
        predictions.extend(pipeline.predict(x_test[start : start + TRAINING_BATCH_SIZE]))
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
        "evaluation": {
            "method": "stratified random holdout" if min(label_counts.values()) >= 2 else "random holdout",
            "test_size": len(y_test),
            "random_state": 42,
            "epochs": TRAINING_EPOCHS,
            "batch_size": TRAINING_BATCH_SIZE,
        },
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
