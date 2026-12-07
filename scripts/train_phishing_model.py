from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from phoenix_ai.config import Config
from phoenix_ai.ml.ingestion import load_ealvaradob_from_csv, load_ealvaradob_from_json, load_huggingface_ealvaradob, load_phishtank_csv, merge_training_sources
from phoenix_ai.ml.training import train_and_save_model


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the Phoenix.ai phishing classifier")
    parser.add_argument("--phishtank-url", default="")
    parser.add_argument("--ealvaradob-csv", default="")
    parser.add_argument("--ealvaradob-json", default="")
    parser.add_argument("--huggingface-split", default="")
    parser.add_argument("--huggingface-config", default="combined_reduced")
    parser.add_argument("--artifact-path", default=Config.MODEL_ARTIFACT_PATH)
    parser.add_argument("--metadata-path", default=Config.MODEL_METADATA_PATH)
    args = parser.parse_args()

    sources = []
    if args.phishtank_url:
        sources.append(load_phishtank_csv(args.phishtank_url))
    if args.ealvaradob_csv:
        sources.append(load_ealvaradob_from_csv(Path(args.ealvaradob_csv)))
    if args.ealvaradob_json:
        sources.append(load_ealvaradob_from_json(Path(args.ealvaradob_json)))
    if args.huggingface_split:
        print(
            f"Loading Hugging Face dataset ealvaradob/phishing-dataset "
            f"(config={args.huggingface_config}, split={args.huggingface_split})...",
            flush=True,
        )
        sources.append(
            load_huggingface_ealvaradob(
                config_name=args.huggingface_config,
                split=args.huggingface_split,
            )
        )

    if not sources:
        parser.error("Choose at least one source: --huggingface-split, --phishtank-url, --ealvaradob-csv, or --ealvaradob-json")

    dataset = merge_training_sources(*sources)
    print(f"Loaded {len(dataset)} unique labeled examples. Training memory-efficient classifier...", flush=True)
    result = train_and_save_model(
        dataset,
        artifact_path=args.artifact_path,
        metadata_path=args.metadata_path,
        progress_callback=lambda message: print(message, flush=True),
    )
    print(f"Trained model saved to {result.artifact_path}")
    print(f"Metadata saved to {result.metadata_path}")
    print(result.metrics)


if __name__ == "__main__":
    main()
