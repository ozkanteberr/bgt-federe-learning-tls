import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pandas as pd

CONFIG_FILE = "ortak_yapilandirma.json"


@dataclass(frozen=True)
class Split:
    X: np.ndarray
    y: np.ndarray
    ids: np.ndarray


@dataclass(frozen=True)
class DataPackage:
    root: Path
    config: dict

    @classmethod
    def open(cls, root: str | Path, config_file: str = CONFIG_FILE) -> "DataPackage":
        root = Path(root)
        with open(root / config_file, encoding="utf-8") as f:
            return cls(root=root, config=json.load(f))

    @property
    def features(self) -> list[str]:
        return list(self.config["preprocessing"]["features"])

    @property
    def input_dim(self) -> int:
        return len(self.features)

    @property
    def label_column(self) -> str:
        return self.config["dataset"]["label_column"]

    @property
    def id_column(self) -> str:
        return self.config["dataset"]["id_column"]

    @property
    def positive_class(self) -> int:
        return int(self.config["dataset"]["positive_class"])

    @property
    def client_ids(self) -> list[int]:
        return [int(c) for c in self.config["federated"]["client_ids"]]

    def split_path(self, split: str) -> Path:
        return self.root / self.config["dataset"]["files"][split]

    def verify_integrity(self, splits: Iterable[str] | None = None) -> None:
        expected = self.config["dataset"]["sha256"]
        corrupted = [split for split in splits or expected if sha256_of(self.split_path(split)) != expected[split]]
        if corrupted:
            raise ValueError(f"SHA-256 mismatch for splits: {', '.join(corrupted)}")

    def scale(self, X: np.ndarray) -> np.ndarray:
        params = self.config["preprocessing"]
        mean = np.array([params["mean"][f] for f in self.features], dtype=np.float64)
        scale = np.array([params["scale"][f] for f in self.features], dtype=np.float64)
        return (X - mean) / scale

    def load(self, split: str) -> Split:
        df = pd.read_csv(self.split_path(split), float_precision="round_trip")
        X = self.scale(df[self.features].to_numpy(dtype=np.float64))
        return Split(
            X=X.astype(np.float32),
            y=df[self.label_column].to_numpy(dtype=np.float32),
            ids=df[self.id_column].to_numpy(),
        )


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()
