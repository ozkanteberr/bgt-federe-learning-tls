import numpy as np
import pytest

from fedids.data.partition import class_counts, client_file, partition, require_partitions, write_partitions


@pytest.mark.parametrize("scheme", ["iid", "noniid"])
def test_partition_matches_configured_counts(synthetic_package, scheme):
    y = synthetic_package.load("train").y
    counts = class_counts(synthetic_package, scheme)
    assignments = partition(y, counts, positive_class=1, seed=42)
    for client, idx in assignments.items():
        normal, attack = counts[client]
        assert int((y[idx] == 1).sum()) == attack
        assert int((y[idx] == 0).sum()) == normal


@pytest.mark.parametrize("scheme", ["iid", "noniid"])
def test_partition_is_disjoint_and_covers_training_set(synthetic_package, scheme):
    y = synthetic_package.load("train").y
    assignments = partition(y, class_counts(synthetic_package, scheme), positive_class=1, seed=42)
    merged = np.concatenate(list(assignments.values()))
    assert len(merged) == len(np.unique(merged)) == len(y)


def test_partition_depends_only_on_seed(synthetic_package):
    y = synthetic_package.load("train").y
    counts = class_counts(synthetic_package, "iid")
    first = partition(y, counts, positive_class=1, seed=42)
    again = partition(y, counts, positive_class=1, seed=42)
    other = partition(y, counts, positive_class=1, seed=43)
    assert all(np.array_equal(first[c], again[c]) for c in first)
    assert any(not np.array_equal(first[c], other[c]) for c in first)


def test_partition_rejects_impossible_counts(synthetic_package):
    y = synthetic_package.load("train").y
    with pytest.raises(ValueError, match="attack"):
        partition(y, {1: (0, 41)}, positive_class=1, seed=42)


def test_write_partitions_saves_client_files_and_table_rows(synthetic_package, tmp_path):
    rows = write_partitions(synthetic_package, tmp_path / "processed", seed=42)
    assert len(rows) == 8
    saved = np.load(client_file(tmp_path / "processed", 42, "noniid", 4))
    assert saved["X"].shape == (20, 3)
    assert int(saved["y"].sum()) == 4
    assert int(saved["positive_class"]) == 1
    assert {r["normal_ratio"] for r in rows if r["scheme"] == "noniid"} == {0.2, 0.4, 0.6, 0.8}


def test_run_is_stopped_when_client_files_belong_to_another_package(synthetic_package, tmp_path):
    out = tmp_path / "processed"
    with pytest.raises(RuntimeError, match="Missing client file"):
        require_partitions(synthetic_package, out, 42, "iid")
    write_partitions(synthetic_package, out, 42)
    require_partitions(synthetic_package, out, 42, "iid")

    path = client_file(out, 42, "iid", 1)
    saved = dict(np.load(path))
    saved["X"] = saved["X"] + 1
    np.savez(path, **saved)
    with pytest.raises(RuntimeError, match="does not come from"):
        require_partitions(synthetic_package, out, 42, "iid")
