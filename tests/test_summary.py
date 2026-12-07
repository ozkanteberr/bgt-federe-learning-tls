import json

import pytest

from fedids.summary import summarize_seeds


def write_run(run_dir, seed, f1):
    path = run_dir / f"seed_{seed}"
    path.mkdir(parents=True)
    metrics = {"accuracy": f1, "precision": f1, "attack_recall": f1, "f1": f1, "fpr": 0.0}
    (path / "metrics.json").write_text(json.dumps({"seed": seed, "test": metrics}), encoding="utf-8")


def test_summary_reports_mean_and_sample_std(tmp_path):
    for seed, f1 in [(42, 0.90), (43, 0.92), (44, 0.94)]:
        write_run(tmp_path, seed, f1)
    summary = summarize_seeds(tmp_path)
    assert summary["seeds"] == "42 43 44"
    assert summary["f1_mean"] == pytest.approx(0.92)
    assert summary["f1_std"] == pytest.approx(0.02)


def test_summary_requires_seed_runs(tmp_path):
    with pytest.raises(FileNotFoundError):
        summarize_seeds(tmp_path)
