import json

import numpy as np
import pandas as pd
import pytest

from fedids.data.dataset import DataPackage, sha256_of

FEATURES = ["f_a", "f_b", "f_c"]
SPLIT_SIZES = {"train": (40, 40), "val": (5, 5), "test": (5, 5)}


@pytest.fixture
def synthetic_package(tmp_path) -> DataPackage:
    rng = np.random.default_rng(0)
    (tmp_path / "data").mkdir()
    files, hashes, next_id = {}, {}, 1
    for split, (normal, attack) in SPLIT_SIZES.items():
        n = normal + attack
        df = pd.DataFrame(rng.normal(10, 3, size=(n, len(FEATURES))), columns=FEATURES)
        df.insert(0, "rid", np.arange(next_id, next_id + n))
        df["target"] = [0] * normal + [1] * attack
        next_id += n
        files[split] = f"data/{split}.csv"
        df.to_csv(tmp_path / files[split], index=False)
        hashes[split] = sha256_of(tmp_path / files[split])

    config = {
        "dataset": {"files": files, "sha256": hashes, "id_column": "rid", "label_column": "target", "positive_class": 1},
        "preprocessing": {
            "features": FEATURES,
            "mean": {f: 10.0 for f in FEATURES},
            "scale": {f: 2.0 for f in FEATURES},
        },
        "model": {"layers": [len(FEATURES), 8, 4, 1]},
        "central_training": {"learning_rate": 0.01, "batch_size": 16, "epochs": 3, "seed": 42},
        "federated": {"client_ids": [1, 2, 3, 4]},
        "partitioning": {
            "iid": {"normal_per_client": 10, "attack_per_client": 10},
            "non_iid": {
                "normal_counts": {"1": 4, "2": 8, "3": 12, "4": 16},
                "attack_counts": {"1": 16, "2": 12, "3": 8, "4": 4},
            },
        },
        "seeds": {"repeats_E3_E6": [42, 43]},
    }
    (tmp_path / "ortak_yapilandirma.json").write_text(json.dumps(config), encoding="utf-8")
    return DataPackage.open(tmp_path)
