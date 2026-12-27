"""Evaluate an already trained model on a CSV that was not part of this project, e.g. one brought to the oral defence.

The model is not trained or tuned here, and the scaling parameters come from the shared JSON; they are never refitted.
"""

import argparse
import io
import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd
import torch

from fedids.config import PROJECT_ROOT, project_path
from fedids.data.dataset import DataPackage
from fedids.model import mlp_from_state_dict
from fedids.training import evaluate, predict_logits

DEFAULT_MODEL = PROJECT_ROOT / "results" / "E3" / "iid" / "seed_42" / "model.pt"
NORMAL_NAMES = {"benign", "normal", "0", "0.0"}
TYPE_COLUMN = "attack_type"


class UnusableCsv(ValueError):
    """The file cannot be scored; `reason` is a stable code and the message says what is wrong."""

    def __init__(self, reason: str, message: str, details: list[str] | None = None) -> None:
        super().__init__(message)
        self.reason, self.details = reason, details or []


@dataclass(frozen=True)
class ExternalData:
    X: np.ndarray
    y: np.ndarray | None
    types: np.ndarray | None
    table: pd.DataFrame
    dropped: int


def normalise(name: str) -> str:
    return " ".join(str(name).replace("_", " ").split()).lower()


def read_labels(column: pd.Series, positive_class: int) -> np.ndarray:
    """Accepts 0/1 as well as names such as BENIGN / DDOS-ICMP_FLOOD (anything that is not normal is an attack)."""
    if column.isna().any():
        raise UnusableCsv("empty_labels", f"Column '{column.name}' has {int(column.isna().sum())} empty labels.")
    numeric = pd.to_numeric(column, errors="coerce")
    if numeric.notna().all():
        unknown = sorted(set(numeric.unique()) - {0, 1})
        if unknown:
            raise UnusableCsv("bad_labels", f"Column '{column.name}' must hold 0 and 1, found {unknown[:5]}.")
        return (numeric == positive_class).to_numpy(dtype=np.float32)
    return (~column.astype(str).str.strip().str.lower().isin(NORMAL_NAMES)).to_numpy(dtype=np.float32)


def read_table(raw: bytes) -> pd.DataFrame:
    """Reads comma, tab and semicolon files; spreadsheets with a Turkish locale write the latter with decimal commas."""
    header = raw.split(b"\n", 1)[0]
    separator = max((b",", b";", b"\t"), key=header.count).decode()
    try:
        return pd.read_csv(io.BytesIO(raw), sep=separator, decimal="," if separator == ";" else ".",
                           encoding="utf-8-sig", float_precision="round_trip")
    except (UnicodeDecodeError, pd.errors.ParserError, pd.errors.EmptyDataError) as error:
        raise UnusableCsv("unreadable", f"The file could not be read as CSV: {error}") from error


def load_external(raw: bytes, package: DataPackage) -> ExternalData:
    table = read_table(raw)
    present = {normalise(column): column for column in table.columns}
    missing = [f for f in package.features if normalise(f) not in present]
    if missing:
        raise UnusableCsv("missing_columns", f"{len(missing)} of the {package.input_dim} required feature columns are missing: {', '.join(missing[:8])}"
                          + (" ..." if len(missing) > 8 else ""), missing)
    features = table[[present[normalise(f)] for f in package.features]].apply(pd.to_numeric, errors="coerce")
    usable = np.isfinite(features.to_numpy(dtype=np.float64)).all(axis=1)
    if not usable.any():
        raise UnusableCsv("no_rows", "No row has a numeric value in every feature column.")
    table, features = table[usable].reset_index(drop=True), features[usable]
    label = present.get(normalise(package.label_column))
    kind = present.get(normalise(TYPE_COLUMN))
    if kind is None and label and pd.to_numeric(table[label], errors="coerce").isna().any():
        kind = label  # the original CICIoT2023 files keep the attack name in the label column
    return ExternalData(X=package.scale(features.to_numpy(dtype=np.float64)).astype(np.float32),
                        y=read_labels(table[label], package.positive_class) if label else None,
                        types=table[kind].astype(str).to_numpy() if kind else None,
                        table=table, dropped=int((~usable).sum()))


def by_type(types: np.ndarray, y: np.ndarray, predicted: np.ndarray) -> list[dict]:
    rows = [{"type": str(t), "attack": bool(y[types == t].max()), "total": int((types == t).sum()),
             "correct": int((predicted[types == t] == y[types == t]).sum())} for t in np.unique(types)]
    return sorted(rows, key=lambda row: row["correct"] / row["total"])


def score(raw: bytes, model_path: Path, package: DataPackage, out: Path | None = None) -> dict:
    data = load_external(raw, package)
    model = mlp_from_state_dict(torch.load(model_path, weights_only=True))
    logits = predict_logits(model, data.X)
    predicted = (logits >= 0).astype(np.float32)
    result = {"rows": len(data.X), "dropped_rows": data.dropped, "predicted_attack": int(predicted.sum()),
              "predicted_normal": int(len(predicted) - predicted.sum()), "metrics": None, "by_type": None}
    if data.y is not None:
        # The labels are already 0/1 with 1 = attack here, whatever the positive class is called in the JSON.
        result["metrics"] = evaluate(model, data.X, data.y, 1)
        if data.types is not None:
            result["by_type"] = by_type(data.types, data.y, predicted)
    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        probability = 1 / (1 + np.exp(-logits.astype(np.float64)))
        data.table.assign(predicted=predicted.astype(int), attack_probability=probability.round(6)).to_csv(out, index=False)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="Score a CSV with a trained model: metrics if it has labels, predictions in any case.")
    parser.add_argument("csv", type=Path)
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--out", type=Path, help="Prediction file (default: results/_demo/predictions/<name>.csv)")
    args = parser.parse_args()
    out = args.out or PROJECT_ROOT / "results" / "_demo" / "predictions" / f"{args.csv.stem}.csv"
    try:
        result = score(args.csv.read_bytes(), args.model, DataPackage.open(project_path("data_package")), out)
    except UnusableCsv as error:
        raise SystemExit(f"Cannot evaluate {args.csv.name}: {error}") from error
    print(json.dumps({k: v for k, v in result.items() if k != "by_type"}, indent=2))
    for row in result["by_type"] or []:
        print(f"  {row['type']:<28} {row['correct']:>6} / {row['total']:<6} correct")
    print(f"Predictions: {out}")


if __name__ == "__main__":
    main()
