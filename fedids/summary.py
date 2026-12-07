import argparse
import csv
import json
from pathlib import Path

import numpy as np

from fedids.config import project_path

METRICS = ("accuracy", "precision", "attack_recall", "f1", "fpr")


def summarize_seeds(run_dir: Path, split: str = "test") -> dict:
    results = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(run_dir.glob("seed_*/metrics.json"))]
    if not results:
        raise FileNotFoundError(f"No seed_*/metrics.json under {run_dir}")
    summary = {"run": run_dir.name, "split": split, "seeds": " ".join(str(r["seed"]) for r in results)}
    for metric in METRICS:
        values = np.array([r[split][metric] for r in results])
        summary[f"{metric}_mean"] = values.mean()
        summary[f"{metric}_std"] = values.std(ddof=1) if len(values) > 1 else 0.0
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Mean and sample std of metrics across seed runs.")
    parser.add_argument("run_dir", type=Path, help="Directory holding seed_*/metrics.json, e.g. results/E1")
    parser.add_argument("--split", default="test")
    args = parser.parse_args()

    run_dir = args.run_dir if args.run_dir.is_absolute() else project_path("results_dir").parent / args.run_dir
    summary = summarize_seeds(run_dir, args.split)
    out = run_dir / f"summary_{args.split}.csv"
    with open(out, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary))
        writer.writeheader()
        writer.writerow(summary)
    for metric in METRICS:
        print(f"{metric:14s} {summary[f'{metric}_mean']:.4f} +/- {summary[f'{metric}_std']:.4f}")
    print(f"Summary written to {out}")


if __name__ == "__main__":
    main()
