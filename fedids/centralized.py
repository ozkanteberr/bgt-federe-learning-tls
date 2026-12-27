import argparse
import csv
import json
import time
from pathlib import Path

import torch

from fedids.config import project_path
from fedids.data.dataset import DataPackage
from fedids.model import build_mlp, hidden_layers
from fedids.plots import plot_confusion_matrix, plot_curves
from fedids.training import evaluate, make_loader, seed_everything, train_epoch


def run(package: DataPackage, seed: int, out_dir: Path, epochs: int = 0) -> dict:
    settings = dict(package.config["central_training"])
    settings["epochs"] = epochs or int(settings["epochs"])
    seed_everything(seed)
    train, val, test = (package.load(split) for split in ("train", "val", "test"))

    model = build_mlp(package.input_dim, hidden_layers(package.config["model"]))
    out_dir.mkdir(parents=True, exist_ok=True)
    torch.save(model.state_dict(), out_dir / "initial_model.pt")
    optimizer = torch.optim.Adam(model.parameters(), lr=float(settings["learning_rate"]))
    loader = make_loader(train.X, train.y, int(settings["batch_size"]), seed)

    history = []
    started = time.perf_counter()
    for epoch in range(1, settings["epochs"] + 1):
        epoch_started = time.perf_counter()
        train_loss = train_epoch(model, loader, optimizer)
        epoch_seconds = time.perf_counter() - epoch_started
        val_metrics = evaluate(model, val.X, val.y, package.positive_class)
        history.append({"epoch": epoch, "train_loss": train_loss, "epoch_seconds": epoch_seconds,
                        **{f"val_{k}": v for k, v in val_metrics.items()}})
        print(f"epoch {epoch:2d}  train_loss={train_loss:.4f}  val_loss={val_metrics['loss']:.4f}  "
              f"val_f1={val_metrics['f1']:.4f}  val_fpr={val_metrics['fpr']:.4f}")
    train_seconds = time.perf_counter() - started

    torch.save(model.state_dict(), out_dir / "model.pt")
    result = {
        "experiment": "E1",
        "seed": seed,
        "settings": settings,
        "input_dim": package.input_dim,
        "parameters": sum(p.numel() for p in model.parameters()),
        "train_seconds": train_seconds,
        "val": evaluate(model, val.X, val.y, package.positive_class),
        "test": evaluate(model, test.X, test.y, package.positive_class),
    }
    save_outputs(result, history, out_dir)
    return result


def save_outputs(result: dict, history: list[dict], out_dir: Path) -> None:
    with open(out_dir / "history.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(history[0]))
        writer.writeheader()
        writer.writerows(history)
    (out_dir / "metrics.json").write_text(json.dumps(result, indent=2), encoding="utf-8")

    epochs = [row["epoch"] for row in history]
    plot_curves(epochs, {"train": [r["train_loss"] for r in history], "validation": [r["val_loss"] for r in history]},
                "Epoch", "BCE loss", f"E1 centralized loss (seed {result['seed']})", out_dir / "loss_curve.png")
    plot_confusion_matrix(result["test"], f"E1 test confusion matrix (seed {result['seed']})",
                          out_dir / "confusion_matrix.png")


def main() -> None:
    parser = argparse.ArgumentParser(description="E1: centralized MLP training on the shared data package.")
    parser.add_argument("--package", type=Path, default=project_path("data_package"))
    parser.add_argument("--seeds", type=int, nargs="+")
    parser.add_argument("--epochs", type=int, default=0, help="0 uses the JSON epochs; another value writes to results/_demo, not to E1")
    args = parser.parse_args()

    package = DataPackage.open(args.package)
    package.verify_integrity()
    for seed in args.seeds or [int(package.config["central_training"]["seed"])]:
        folder = Path("_demo") / f"E1_epochs{args.epochs}" if args.epochs else Path("E1")
        result = run(package, seed, project_path("results_dir") / folder / f"seed_{seed}", args.epochs)
        test = result["test"]
        print(f"seed {seed}: train {result['train_seconds']:.1f}s  test acc={test['accuracy']:.4f}  "
              f"precision={test['precision']:.4f}  recall={test['attack_recall']:.4f}  "
              f"f1={test['f1']:.4f}  fpr={test['fpr']:.4f}")


if __name__ == "__main__":
    main()
