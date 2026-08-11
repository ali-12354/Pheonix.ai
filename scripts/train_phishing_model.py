from __future__ import annotations

import argparse
from pathlib import Path

from phoenix_ai.config import Config
from phoenix_ai.ml.ingestion import load_ealvaradob_from_csv, load_ealvaradob_from_json, load_huggingface_ealvaradob, load_phishtank_csv, merge_training_sources
from phoenix_ai.ml.training import train_and_save_model


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the Phoenix.ai phishing classifier")
    parser.add_argument("--phishtank-url", default="https://data.phishtank.com/data/online-valid.csv")
    parser.add_argument("--ealvaradob-csv", default="")
    parser.add_argument("--ealvaradob-json", default="")
    parser.add_argument("--huggingface-split", default="")
    parser.add_argument("--artifact-path", default=Config.MODEL_ARTIFACT_PATH)
    parser.add_argument("--metadata-path", default=Config.MODEL_METADATA_PATH)
    args = parser.parse_args()

    sources = [load_phishtank_csv(args.phishtank_url)]
    if args.ealvaradob_csv:
        sources.append(load_ealvaradob_from_csv(Path(args.ealvaradob_csv)))
    if args.ealvaradob_json:
        sources.append(load_ealvaradob_from_json(Path(args.ealvaradob_json)))
    if args.huggingface_split:
        sources.append(load_huggingface_ealvaradob(split=args.huggingface_split))

    dataset = merge_training_sources(*sources)
    result = train_and_save_model(dataset, artifact_path=args.artifact_path, metadata_path=args.metadata_path)
    print(f"Trained model saved to {result.artifact_path}")
    print(f"Metadata saved to {result.metadata_path}")
    print(result.metrics)


if __name__ == "__main__":
    main()
