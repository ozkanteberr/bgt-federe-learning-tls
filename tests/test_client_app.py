import numpy as np

from fedids.data.partition import write_partitions
from fedids.fl.client_app import load_local_data, loader_seed


def test_honest_client_keeps_its_labels(synthetic_package, tmp_path):
    write_partitions(synthetic_package, tmp_path, seed=42)
    data = load_local_data(tmp_path, 42, "noniid", 1, poison_rate=0.0)
    assert data.flipped == 0
    assert int(data.y.sum()) == 16


def test_malicious_client_flips_the_configured_share_of_attack_labels(synthetic_package, tmp_path):
    write_partitions(synthetic_package, tmp_path, seed=42)
    clean = load_local_data(tmp_path, 42, "noniid", 1, poison_rate=0.0)
    poisoned = load_local_data(tmp_path, 42, "noniid", 1, poison_rate=0.5)
    assert poisoned.flipped == 8
    assert int(poisoned.y.sum()) == 8
    assert np.array_equal(clean.X, poisoned.X)


def test_loader_seed_differs_per_client_and_round():
    seeds = {loader_seed(42, client, rnd) for client in range(1, 5) for rnd in range(1, 11)}
    assert len(seeds) == 40
