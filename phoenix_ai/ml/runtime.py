from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib

from .features import build_model_input


@dataclass(frozen=True)
class ModelPrediction:
    label: int
    probability: float


def load_model_bundle(artifact_path: str | Path) -> Any | None:
    path = Path(artifact_path)
    if not path.exists():
        return None
    return joblib.load(path)


def predict_risk(text: str, *, artifact_path: str | Path) -> ModelPrediction | None:
    bundle = load_model_bundle(artifact_path)
    if bundle is None:
        return None

    sample = [build_model_input(text)]
    probability = float(bundle.predict_proba(sample)[0][1])
    label = int(probability >= 0.5)
    return ModelPrediction(label=label, probability=probability)
