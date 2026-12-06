from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from io import StringIO
from pathlib import Path
from typing import Iterable

import requests

try:
    from datasets import load_dataset  # type: ignore
except Exception:  # pragma: no cover - optional dependency
    load_dataset = None


@dataclass(frozen=True)
class TrainingExample:
    text: str
    label: int
    source: str
    subtype: str = ""


def _clean_text(value: object) -> str:
    return str(value or "").strip()


def _parse_label(value: object) -> int | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in {"1", "true", "phishing", "malicious", "spam", "smishing"}:
        return 1
    if text in {"0", "false", "benign", "legitimate", "safe", "ham"}:
        return 0
    try:
        return int(text)
    except ValueError:
        return None


def _first_nonempty(row: dict[str, object], keys: tuple[str, ...]) -> object | None:
    for key in keys:
        value = row.get(key)
        if value is not None and str(value).strip() != "":
            return value
    return None


def merge_training_sources(*sources: Iterable[TrainingExample]) -> list[TrainingExample]:
    merged: list[TrainingExample] = []
    seen: set[tuple[str, int]] = set()
    for source in sources:
        for example in source:
            key = (example.text, example.label)
            if not example.text or key in seen:
                continue
            merged.append(example)
            seen.add(key)
    return merged


def load_phishtank_csv(csv_url: str = "https://data.phishtank.com/data/online-valid.csv") -> list[TrainingExample]:
    response = requests.get(csv_url, timeout=30)
    response.raise_for_status()
    rows = csv.DictReader(StringIO(response.text))
    examples: list[TrainingExample] = []
    for row in rows:
        url = _clean_text(row.get("url") or row.get("URL") or row.get("phish_url") or next(iter(row.values()), ""))
        if not url:
            continue
        examples.append(TrainingExample(text=url, label=1, source="phishtank", subtype="url"))
    return examples


def _load_tabular_file(path: Path, source: str) -> list[TrainingExample]:
    suffix = path.suffix.lower()
    examples: list[TrainingExample] = []
    if suffix == ".csv":
        with path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for row in reader:
                text = _clean_text(row.get("text") or row.get("content") or row.get("url") or row.get("message"))
                label = _parse_label(_first_nonempty(row, ("label", "class", "target")))
                if text and label is not None:
                    examples.append(TrainingExample(text=text, label=label, source=source, subtype=suffix.lstrip(".")))
    elif suffix == ".jsonl":
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            text = _clean_text(row.get("text") or row.get("content") or row.get("url") or row.get("message"))
            label = _parse_label(_first_nonempty(row, ("label", "class", "target")))
            if text and label is not None:
                examples.append(TrainingExample(text=text, label=label, source=source, subtype=suffix.lstrip(".")))
    elif suffix == ".json":
        payload = json.loads(path.read_text(encoding="utf-8"))
        rows = payload if isinstance(payload, list) else payload.get("data", [])
        for row in rows:
            text = _clean_text(row.get("text") or row.get("content") or row.get("url") or row.get("message"))
            label = _parse_label(_first_nonempty(row, ("label", "class", "target")))
            if text and label is not None:
                examples.append(TrainingExample(text=text, label=label, source=source, subtype=suffix.lstrip(".")))
    return examples


def load_ealvaradob_from_csv(path: str | Path) -> list[TrainingExample]:
    return _load_tabular_file(Path(path), source="ealvaradob/phishing-dataset")


def load_ealvaradob_from_json(path: str | Path) -> list[TrainingExample]:
    return _load_tabular_file(Path(path), source="ealvaradob/phishing-dataset")


def load_huggingface_ealvaradob(*, config_name: str | None = "combined_reduced", split: str = "train") -> list[TrainingExample]:
    if load_dataset is None:
        raise ImportError("datasets is not installed; install it to load ealvaradob/phishing-dataset directly from Hugging Face")

    dataset = load_dataset(
        "ealvaradob/phishing-dataset",
        name=config_name or "combined_reduced",
        split=split,
        trust_remote_code=True,
    )
    examples: list[TrainingExample] = []
    for row in dataset:
        text = _clean_text(row.get("text") or row.get("content") or row.get("url") or row.get("message"))
        label = _parse_label(_first_nonempty(row, ("label", "class", "target")))
        if text and label is not None:
            examples.append(TrainingExample(text=text, label=label, source="ealvaradob/phishing-dataset"))
    return examples
