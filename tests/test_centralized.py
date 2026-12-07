import json

import torch

from fedids.centralized import run


def test_centralized_run_writes_all_outputs(synthetic_package, tmp_path):
    result = run(synthetic_package, seed=42, out_dir=tmp_path)
    for name in ("history.csv", "metrics.json", "model.pt", "initial_model.pt", "loss_curve.png", "confusion_matrix.png"):
        assert (tmp_path / name).exists(), name
    saved = json.loads((tmp_path / "metrics.json").read_text(encoding="utf-8"))
    assert saved["test"]["tp"] + saved["test"]["fn"] == 5
    assert len((tmp_path / "history.csv").read_text().strip().splitlines()) == 1 + 3
    assert result["input_dim"] == 3


def test_centralized_run_is_reproducible_for_a_seed(synthetic_package, tmp_path):
    first = run(synthetic_package, seed=42, out_dir=tmp_path / "a")
    again = run(synthetic_package, seed=42, out_dir=tmp_path / "b")
    assert first["test"] == again["test"]
    weights_a = torch.load(tmp_path / "a" / "model.pt")
    weights_b = torch.load(tmp_path / "b" / "model.pt")
    assert all(torch.equal(weights_a[k], weights_b[k]) for k in weights_a)
