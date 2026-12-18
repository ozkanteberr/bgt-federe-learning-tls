import csv
import json

import pytest

from fedids.report import (comparison_plan, markdown, mean_confusion, paired_comparison, plot_confusion_matrices,
                           plot_learning_curves, plot_poisoning, summary_rows)

SEEDS = (42, 43, 44)


def write_run(results, run, recalls, wall=60.0):
    for seed, recall in zip(SEEDS, recalls):
        seed_dir = results / run / f"seed_{seed}"
        seed_dir.mkdir(parents=True)
        test = {"accuracy": 0.99, "precision": 0.99, "attack_recall": recall, "f1": recall, "fpr": 0.01, "loss": 1 - recall,
                "tn": 99, "fp": 1, "fn": round(100 * (1 - recall)), "tp": round(100 * recall)}
        (seed_dir / "metrics.json").write_text(json.dumps({"seed": seed, "wall_seconds": wall, "test": test}), encoding="utf-8")
        with open(seed_dir / "history.csv", "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["round", "test_f1", "test_attack_recall", "test_fpr"])
            writer.writeheader()
            writer.writerows({"round": r, "test_f1": recall, "test_attack_recall": recall, "test_fpr": 0.01} for r in range(3))


@pytest.fixture
def results(tmp_path):
    write_run(tmp_path, "E3/iid", [0.98, 0.97, 0.99])
    write_run(tmp_path, "E5/flip30", [0.90, 0.88, 0.93])
    write_run(tmp_path, "E6/median_clean", [0.97, 0.97, 0.98])
    write_run(tmp_path, "E6/median_flip30", [0.96, 0.95, 0.97])
    return tmp_path


def test_paired_comparison_uses_per_seed_differences(results):
    row = paired_comparison(results, "attack", "E5/flip30", "E3/iid")
    assert row["attack_recall_delta"] == pytest.approx(-0.0767, abs=1e-4)
    assert row["attack_recall_delta_std"] == pytest.approx(0.0153, abs=1e-4)
    assert 0 < row["attack_recall_p_paired"] < 0.05


def test_comparison_plan_only_lists_runs_that_exist(results):
    names = [name for name, _, _ in comparison_plan(results)]
    assert names == ["attack flip30", "median cost on clean data", "median benefit under flip30"]


def test_markdown_and_figures_are_written(results):
    rows = summary_rows(results)
    assert [r["run"] for r in rows] == ["E3/iid", "E5/flip30", "E6/median_clean", "E6/median_flip30"]
    assert "E5/flip30" in markdown(rows, [], [])
    plot_learning_curves(results, results)
    plot_poisoning(results, results)
    assert (results / "learning_curves.png").exists() and (results / "poisoning_defense.png").exists()


def test_confusion_matrix_is_averaged_over_seeds(results):
    assert mean_confusion(results / "E5/flip30").tolist() == [[99, 1], [pytest.approx(9.67, abs=0.01), pytest.approx(90.33, abs=0.01)]]
    plot_confusion_matrices(results, results)
    assert (results / "confusion_matrices.png").exists()
