import csv
import json
import time
from logging import INFO
from pathlib import Path

import torch
from flwr.app import ArrayRecord, ConfigRecord, Context, MetricRecord
from flwr.common.logger import log
from flwr.serverapp import Grid, ServerApp

from fedids.config import load_config, runtime_path
from fedids.data.dataset import DataPackage, Split
from fedids.data.partition import class_counts
from fedids.fl.strategies import build_strategy
from fedids.model import build_mlp, hidden_layers
from fedids.plots import plot_confusion_matrix, plot_curves
from fedids.training import evaluate, seed_everything

app = ServerApp()
REPORTED = ("accuracy", "precision", "attack_recall", "f1", "fpr")


class CentralEvaluator:
    """Evaluates the global model on the server-only validation and test sets after every round."""

    def __init__(self, model: torch.nn.Module, val: Split, test: Split, positive_class: int,
                 checkpoint_dir: Path | None = None) -> None:
        self.model, self.val, self.test, self.positive_class = model, val, test, positive_class
        self.checkpoint_dir = checkpoint_dir
        self.history: list[dict] = []
        self.latest: dict = {}

    def __call__(self, server_round: int, arrays: ArrayRecord) -> MetricRecord:
        self.model.load_state_dict(arrays.to_torch_state_dict())
        if self.checkpoint_dir is not None:
            self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
            torch.save(self.model.state_dict(), self.checkpoint_dir / f"round_{server_round:02d}.pt")
        val = evaluate(self.model, self.val.X, self.val.y, self.positive_class)
        test = evaluate(self.model, self.test.X, self.test.y, self.positive_class)
        self.latest = {"round": server_round, "val": val, "test": test}
        self.history.append({"round": server_round, **{f"val_{k}": v for k, v in val.items()},
                             **{f"test_{k}": v for k, v in test.items()}})
        log(INFO, "round %d  val_f1=%.4f val_fpr=%.4f  test_f1=%.4f test_recall=%.4f test_fpr=%.4f  "
            "test_loss=%.4f tn=%d fp=%d fn=%d tp=%d", server_round, val["f1"], val["fpr"], test["f1"], test["attack_recall"],
            test["fpr"], test["loss"], test["tn"], test["fp"], test["fn"], test["tp"])
        return MetricRecord({f"val-{k}": float(val[k]) for k in ("loss", *REPORTED)})


def run_directory(run_config: dict, seed: int) -> Path:
    return runtime_path(str(run_config["output-dir"])) / str(run_config["experiment"]) / str(run_config["run-name"]) / f"seed_{seed}"


def package_directory(run_config: dict) -> Path:
    """An empty package-dir means the data package named in config/common.yaml, which travels with the app."""
    return runtime_path(str(run_config["package-dir"]) or load_config()["data_package"])


def write_csv(rows: list[dict], path: Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def save_outputs(out_dir: Path, summary: dict, evaluator: CentralEvaluator, strategy) -> None:
    (out_dir / "metrics.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    write_csv(evaluator.history, out_dir / "history.csv")
    if strategy.norm_log:
        write_csv(strategy.norm_log, out_dir / "update_norms.csv")
    if getattr(strategy, "clip_log", None):
        write_csv(strategy.clip_log, out_dir / "clip_thresholds.csv")
    rounds = [row["round"] for row in evaluator.history]
    title = f"{summary['experiment']} {summary['run_name']} (seed {summary['seed']})".replace("  ", " ")
    plot_curves(rounds, {f"test {m}": [row[f"test_{m}"] for row in evaluator.history] for m in ("f1", "attack_recall", "fpr")},
                "Round", "Score", f"{title}: test metrics per round", out_dir / "round_metrics.png")
    plot_curves(rounds, {"validation": [row["val_loss"] for row in evaluator.history],
                         "test": [row["test_loss"] for row in evaluator.history]},
                "Round", "BCE loss", f"{title}: loss per round", out_dir / "round_loss.png")
    plot_confusion_matrix(summary["test"], f"{title}: final test", out_dir / "confusion_matrix.png")


@app.main()
def main(grid: Grid, context: Context) -> None:
    run = context.run_config
    package = DataPackage.open(package_directory(run))
    package.verify_integrity(("val", "test"))  # the training split is never mounted on the server
    federated = package.config["federated"]
    seed = int(run["seed"])
    rounds = int(run["num-server-rounds"]) or int(federated["num_rounds"])
    out_dir = run_directory(run, seed)
    out_dir.mkdir(parents=True, exist_ok=True)

    seed_everything(seed)
    model = build_mlp(package.input_dim, hidden_layers(package.config["model"]))
    torch.save(model.state_dict(), out_dir / "initial_model.pt")
    initial_arrays = ArrayRecord(model.state_dict())

    evaluator = CentralEvaluator(model, package.load("val"), package.load("test"), package.positive_class,
                                 checkpoint_dir=out_dir / "rounds")
    strategy = build_strategy(str(run["aggregation"]), float(run["clip-norm"]), len(package.client_ids),
                              agreed_examples={c: sum(n) for c, n in class_counts(package, str(run["partition-scheme"])).items()})
    training_settings = {"learning-rate": float(federated["learning_rate"]),
                         "batch-size": int(federated["batch_size"]),
                         "local-epochs": int(run["local-epochs"]) or int(federated["local_epochs"])}

    started = time.perf_counter()
    result = strategy.start(grid=grid, initial_arrays=initial_arrays, num_rounds=rounds,
                            train_config=ConfigRecord(training_settings), evaluate_fn=evaluator)
    elapsed = time.perf_counter() - started

    torch.save(result.arrays.to_torch_state_dict(), out_dir / "model.pt")
    summary = {
        "experiment": run["experiment"], "run_name": run["run-name"], "seed": seed, "rounds": rounds,
        "partition_scheme": run["partition-scheme"], "aggregation": run["aggregation"],
        "clip_norm": (float(run["clip-norm"]) or "round-median") if run["aggregation"] == "clip" else None,
        "training_settings": training_settings, "wall_seconds": elapsed,
        "val": evaluator.latest["val"], "test": evaluator.latest["test"],
    }
    save_outputs(out_dir, summary, evaluator, strategy)
    log(INFO, "Results written to %s", out_dir)
