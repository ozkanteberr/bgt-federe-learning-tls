import argparse
import csv
from pathlib import Path

import numpy as np

from fedids.config import project_path
from fedids.data.dataset import DataPackage

SCHEMES = ("iid", "noniid")


def class_counts(package: DataPackage, scheme: str) -> dict[int, tuple[int, int]]:
    spec = package.config["partitioning"]
    if scheme == "iid":
        iid = spec["iid"]
        return {c: (int(iid["normal_per_client"]), int(iid["attack_per_client"])) for c in package.client_ids}
    if scheme == "noniid":
        non_iid = spec["non_iid"]
        return {
            c: (int(non_iid["normal_counts"][str(c)]), int(non_iid["attack_counts"][str(c)]))
            for c in package.client_ids
        }
    raise ValueError(f"Unknown partition scheme: {scheme}")


def partition(y: np.ndarray, counts: dict[int, tuple[int, int]], positive_class: int, seed: int) -> dict[int, np.ndarray]:
    rng = np.random.default_rng(seed)
    pools = {
        "normal": rng.permutation(np.flatnonzero(y != positive_class)),
        "attack": rng.permutation(np.flatnonzero(y == positive_class)),
    }
    needed = {
        "normal": sum(n for n, _ in counts.values()),
        "attack": sum(a for _, a in counts.values()),
    }
    for kind, pool in pools.items():
        if needed[kind] > len(pool):
            raise ValueError(f"Partition needs {needed[kind]} {kind} records but only {len(pool)} exist")

    offsets = {"normal": 0, "attack": 0}
    assignments = {}
    for client in sorted(counts):
        parts = []
        for kind, count in zip(("normal", "attack"), counts[client]):
            parts.append(pools[kind][offsets[kind]:offsets[kind] + count])
            offsets[kind] += count
        assignments[client] = rng.permutation(np.concatenate(parts))
    return assignments


def client_file(processed_dir: Path, seed: int, scheme: str, client: int) -> Path:
    return processed_dir / f"client_{client}" / f"seed_{seed}" / f"{scheme}.npz"


def write_partitions(package: DataPackage, processed_dir: Path, seed: int) -> list[dict]:
    train = package.load("train")
    rows = []
    for scheme in SCHEMES:
        assignments = partition(train.y, class_counts(package, scheme), package.positive_class, seed)
        for client, idx in assignments.items():
            path = client_file(processed_dir, seed, scheme, client)
            path.parent.mkdir(parents=True, exist_ok=True)
            np.savez(path, X=train.X[idx], y=train.y[idx], ids=train.ids[idx], positive_class=package.positive_class)
            attack = int((train.y[idx] == package.positive_class).sum())
            rows.append({
                "seed": seed, "scheme": scheme, "client": client, "total": len(idx),
                "normal": len(idx) - attack, "attack": attack,
                "normal_ratio": round((len(idx) - attack) / len(idx), 4),
            })
    return rows


def require_partitions(package: DataPackage, processed_dir: Path, seed: int, scheme: str) -> None:
    """Stops a run whose client files are missing or were cut from another data package than the one the server uses."""
    paths = [client_file(processed_dir, seed, scheme, client) for client in package.client_ids]
    if missing := [path for path in paths if not path.exists()]:
        raise RuntimeError(f"Missing client file {missing[0]}; run: python -m fedids.data.partition --seeds {seed}")
    train = package.load("train")
    order = {record: row for row, record in enumerate(train.ids.tolist())}
    for path in paths:
        saved = np.load(path)
        rows = [order.get(record, -1) for record in saved["ids"].tolist()]
        if min(rows) < 0 or not np.array_equal(train.X[rows], saved["X"]) or not np.array_equal(train.y[rows], saved["y"]):
            raise RuntimeError(f"{path} does not come from {package.root}; run: python -m fedids.data.partition")


def write_table(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Split the training set across clients (IID and Non-IID).")
    parser.add_argument("--package", type=Path, default=project_path("data_package"))
    parser.add_argument("--out", type=Path, default=project_path("processed_dir"))
    parser.add_argument("--seeds", type=int, nargs="+")
    args = parser.parse_args()

    package = DataPackage.open(args.package)
    package.verify_integrity()
    seeds = args.seeds or package.config["seeds"]["repeats_E3_E6"]

    rows = [row for seed in seeds for row in write_partitions(package, args.out, seed)]
    table = project_path("results_dir") / "partitions.csv"
    write_table(rows, table)
    for row in rows:
        print(row)
    print(f"Table written to {table}")


if __name__ == "__main__":
    main()
