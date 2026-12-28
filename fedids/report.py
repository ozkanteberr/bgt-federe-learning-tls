import argparse
import csv
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
from scipy import stats

from fedids.config import project_path
from fedids.data.dataset import DataPackage
from fedids.summary import METRICS, summarize_seeds

SERIES_COLORS = ("#257de0", "#f47230", "#00b894")
COMPARED = ("f1", "attack_recall", "fpr", "loss")


def run_dirs(results: Path) -> list[Path]:
    found = sorted({p.parent.parent for p in results.glob("E*/**/seed_*/metrics.json")})
    return [d for d in found if not d.name.startswith("_")]


def label(results: Path, run_dir: Path) -> str:
    return run_dir.relative_to(results).as_posix()


def per_seed(run_dir: Path) -> dict[int, dict]:
    return {int(p.parent.name.removeprefix("seed_")): json.loads(p.read_text(encoding="utf-8"))
            for p in sorted(run_dir.glob("seed_*/metrics.json"))}


def mean_std(values: list[float]) -> tuple[float, float]:
    values = np.asarray(values, dtype=float)
    return float(values.mean()), float(values.std(ddof=1)) if len(values) > 1 else 0.0


def summary_rows(results: Path) -> list[dict]:
    rows = []
    for run_dir in run_dirs(results):
        row = summarize_seeds(run_dir)
        row["run"] = label(results, run_dir)
        seconds = [m.get("wall_seconds", m.get("train_seconds")) for m in per_seed(run_dir).values()]
        row["seconds_mean"], row["seconds_std"] = mean_std(seconds)
        row["loss_mean"], row["loss_std"] = mean_std([m["test"]["loss"] for m in per_seed(run_dir).values()])
        rows.append(row)
    return rows


def paired_comparison(results: Path, name: str, treated: str, baseline: str) -> dict | None:
    treated_runs, baseline_runs = per_seed(results / treated), per_seed(results / baseline)
    seeds = sorted(set(treated_runs) & set(baseline_runs))
    if len(seeds) < 2:
        return None
    row = {"comparison": name, "treated": treated, "baseline": baseline, "seeds": " ".join(map(str, seeds))}
    for metric in COMPARED:
        diffs = np.array([treated_runs[s]["test"][metric] - baseline_runs[s]["test"][metric] for s in seeds])
        row[f"{metric}_delta"] = float(diffs.mean())
        row[f"{metric}_delta_std"] = float(diffs.std(ddof=1))
        row[f"{metric}_p_paired"] = float(stats.ttest_1samp(diffs, 0.0).pvalue) if np.ptp(diffs) > 1e-12 else float("nan")
    return row


def comparison_plan(results: Path) -> list[tuple[str, str, str]]:
    attacks = sorted(p.name for p in (results / "E5").glob("flip*")) if (results / "E5").exists() else []
    plan = [("non-IID effect", "E4/noniid", "E3/iid"), ("TLS vs plaintext", "E3/iid", "E2/iid")]
    plan += [(f"attack {a}", f"E5/{a}", "E3/iid") for a in attacks]
    for agg in ("median", "clip"):
        plan.append((f"{agg} cost on clean data", f"E6/{agg}_clean", "E3/iid"))
        plan += [(f"{agg} benefit under {a}", f"E6/{agg}_{a}", f"E5/{a}") for a in attacks]
    for boosted in boosting_runs(results):
        name = boosted.name
        if name.startswith("fedavg_"):
            plan.append((f"boosted attack {name.removeprefix('fedavg_')}", f"E7/{name}", "E3/iid"))
        else:
            agg, _, attack = name.partition("_")
            plan.append((f"{agg} benefit under boosted {attack}", f"E7/{name}", f"E7/fedavg_{attack}"))
    return [(n, t, b) for n, t, b in plan if (results / t).exists() and (results / b).exists()]


def boosting_runs(results: Path) -> list[Path]:
    order = {"fedavg": 0, "median": 1, "clip": 2}
    found = [p for p in (results / "E7").glob("*") if p.is_dir()] if (results / "E7").exists() else []
    return sorted(found, key=lambda p: order.get(p.name.partition("_")[0], 9))


def traffic_rows(results: Path) -> list[dict]:
    """Traffic between the four clients and the SuperLink; the capture also holds loopback and host CLI packets."""
    rows = []
    for experiment in ("E2", "E3"):
        records = [json.loads(p.read_text(encoding="utf-8")) for p in sorted((results / experiment).glob("*/seed_*/runner.json"))]
        records = [r for r in records if "traffic" in r]
        if not records:
            continue
        row = {"experiment": experiment, "connection": records[0]["connection"], "runs": len(records)}
        clients = [r["traffic"]["peers"]["clients"] for r in records]
        for key in ("tcp_packets", "wire_bytes", "to_server_wire_bytes", "from_server_wire_bytes", "plaintext_markers"):
            row[f"{key}_mean"], row[f"{key}_std"] = mean_std([c.get(key, 0) for c in clients])
        row["whole_capture_wire_bytes_mean"], row["whole_capture_wire_bytes_std"] = mean_std([r["traffic"]["wire_bytes"] for r in records])
        row["seconds_mean"], row["seconds_std"] = mean_std([r["traffic"]["run_seconds"] for r in records])
        hellos = {f"{h['version']} {h['cipher_suite']}" for r in records for h in r["traffic"]["tls_server_hellos"]}
        row["tls_negotiated"] = "; ".join(sorted(hellos)) or "none"
        rows.append(row)
    return rows


def write_csv(rows: list[dict], path: Path) -> None:
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def tls_overhead(traffic: list[dict]) -> str:
    size = {t["experiment"]: t["wire_bytes_mean"] for t in traffic}
    return f"TLS adds {100 * (size['E3'] / size['E2'] - 1):.1f}% to the client-server traffic (E3 vs E2)." if {"E2", "E3"} <= size.keys() else ""


def markdown(rows: list[dict], comparisons: list[dict], traffic: list[dict]) -> str:
    lines = ["# Results (test set, mean ± sample std over seeds)", "",
             "| Run | Seeds | Accuracy | Precision | Attack recall | F1 | FPR | BCE loss | Seconds |", "|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        cells = [f"{r[f'{m}_mean']:.4f} ± {r[f'{m}_std']:.4f}" for m in (*METRICS, "loss")]
        lines.append(f"| {r['run']} | {r['seeds']} | " + " | ".join(cells) + f" | {r['seconds_mean']:.0f} ± {r['seconds_std']:.0f} |")
    lines += ["", "## Paired comparisons (same seed = same partition, initial weights and flipped labels)", "",
              "| Comparison | ΔF1 | ΔAttack recall | ΔFPR | ΔBCE loss | p (F1) | p (recall) | p (loss) |", "|---|---|---|---|---|---|---|---|"]
    for c in comparisons:
        lines.append(f"| {c['comparison']} | " + " | ".join(f"{c[f'{m}_delta']:+.4f} ± {c[f'{m}_delta_std']:.4f}" for m in COMPARED)
                     + "".join(f" | {c[f'{m}_p_paired']:.3f}" for m in ("f1", "attack_recall", "loss")) + " |")
    if traffic:
        lines += ["", "## Network cost (whole 10-round run, traffic between the four clients and the SuperLink)", "",
                  "| Experiment | Mode | Runs | Packets | Wire MB | Client to server MB | Server to client MB | Whole capture MB | Run seconds | "
                  "Plaintext markers / run | Negotiated |", "|---|---|---|---|---|---|---|---|---|---|---|"]
        for t in traffic:
            lines.append(f"| {t['experiment']} | {t['connection']} | {t['runs']} | {t['tcp_packets_mean']:.0f} ± {t['tcp_packets_std']:.0f} | "
                         f"{t['wire_bytes_mean'] / 1e6:.2f} ± {t['wire_bytes_std'] / 1e6:.2f} | "
                         f"{t['to_server_wire_bytes_mean'] / 1e6:.2f} | {t['from_server_wire_bytes_mean'] / 1e6:.2f} | "
                         f"{t['whole_capture_wire_bytes_mean'] / 1e6:.2f} | {t['seconds_mean']:.0f} ± {t['seconds_std']:.0f} | "
                         f"{t['plaintext_markers_mean']:.0f} | {t['tls_negotiated']} |")
        lines += ["", tls_overhead(traffic)]
    return "\n".join(lines).rstrip() + "\n"


def round_history(run_dir: Path, column: str) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    tables = []
    for path in sorted(run_dir.glob("seed_*/history.csv")):
        with open(path, encoding="utf-8") as f:
            tables.append([(int(r["round"]), float(r[column])) for r in csv.DictReader(f)])
    rounds = np.array([r for r, _ in tables[0]])
    values = np.array([[v for _, v in t] for t in tables])
    return rounds, values.mean(axis=0), values.std(axis=0, ddof=1) if len(values) > 1 else np.zeros(len(rounds))


def style(ax, xlabel: str, ylabel: str, title: str) -> None:
    ax.set(xlabel=xlabel, ylabel=ylabel, title=title)
    ax.grid(alpha=0.25, linewidth=0.6)
    ax.spines[["top", "right"]].set_visible(False)


def plot_learning_curves(results: Path, out: Path) -> None:
    runs = [(name, results / path) for name, path in (("E2 IID plaintext", "E2/iid"), ("E3 IID TLS", "E3/iid"), ("E4 non-IID TLS", "E4/noniid"))]
    runs = [(n, d) for n, d in runs if d.exists()]
    if not runs:
        return
    fig, axes = plt.subplots(1, 3, figsize=(13, 3.8))
    for ax, (column, title) in zip(axes, (("test_f1", "F1"), ("test_attack_recall", "Attack recall"), ("test_fpr", "FPR"))):
        for color, (name, run_dir) in zip(SERIES_COLORS, runs):
            rounds, mean, std = round_history(run_dir, column)
            dashed = name.startswith("E2")
            ax.plot(rounds[1:], mean[1:], color=color, linewidth=2, marker="o", markersize=4, label=name,
                    linestyle="--" if dashed else "-", zorder=3 if dashed else 2)
            ax.fill_between(rounds[1:], (mean - std)[1:], (mean + std)[1:], color=color, alpha=0.15, linewidth=0)
        style(ax, "Round", title, f"Test {title} per round")
        ax.set_xticks(rounds[1:])
    axes[0].legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out / "learning_curves.png", dpi=150)
    plt.close(fig)


def plot_poisoning(results: Path, out: Path) -> None:
    attacks = sorted((p.name for p in (results / "E5").glob("flip*")), key=lambda a: int(a.removeprefix("flip"))) if (results / "E5").exists() else []
    if not attacks:
        return
    rates = [0] + [int(a.removeprefix("flip")) for a in attacks]
    lines = {"FedAvg": ["E3/iid"] + [f"E5/{a}" for a in attacks],
             "Coordinate median": ["E6/median_clean"] + [f"E6/median_{a}" for a in attacks],
             "Median-norm clipping": ["E6/clip_clean"] + [f"E6/clip_{a}" for a in attacks]}
    fig, axes = plt.subplots(1, 3, figsize=(13, 3.8))
    for ax, (metric, title) in zip(axes, (("attack_recall", "Attack recall"), ("fpr", "FPR"), ("loss", "BCE loss"))):
        for offset, color, (name, paths) in zip((-1.5, 0.0, 1.5), SERIES_COLORS, lines.items()):
            points = [(rate, [m["test"][metric] for m in per_seed(results / p).values()]) for rate, p in zip(rates, paths) if (results / p).exists()]
            if not points:
                continue
            xs = [x + offset for x, _ in points]
            stats_ = [mean_std(v) for _, v in points]
            ax.errorbar(xs, [m for m, _ in stats_], yerr=[s for _, s in stats_], color=color, linewidth=2,
                        marker="o", markersize=5, capsize=3, label=name)
        style(ax, "Flipped attack labels on client 1 (%)", title, f"Test {title} vs poisoning rate")
        ax.set_xticks(rates)
    axes[2].legend(frameon=False, loc="upper left")
    fig.tight_layout()
    fig.savefig(out / "poisoning_defense.png", dpi=150)
    plt.close(fig)


def plot_boosting(results: Path, out: Path) -> None:
    boosted = boosting_runs(results)
    if not boosted:
        return
    flip = boosted[0].name.split("_")[1]
    bars = [("E3 clean\nFedAvg", results / "E3" / "iid"), (f"E5 {flip}\nFedAvg", results / "E5" / flip)]  # E7 = same flip, scaled
    names = {"fedavg": "FedAvg", "median": "Median", "clip": "Clipping"}
    bars += [(f"E7 ×{p.name.rsplit('_x', 1)[1]}\n{names.get(p.name.partition('_')[0], p.name)}", p) for p in boosted]
    bars = [(n, d) for n, d in bars if d.exists()]
    colors = ["#8a94a6", "#8a94a6"] + list(SERIES_COLORS)
    fig, axes = plt.subplots(1, 3, figsize=(13, 3.9))
    fig.suptitle(f"Client 1 flips {flip.removeprefix('flip')}% of attack labels and scales its update (E7) vs. baselines", fontsize=11)
    for ax, (metric, title) in zip(axes, (("attack_recall", "Attack recall"), ("fpr", "FPR"), ("loss", "BCE loss"))):
        stats_ = [mean_std([m["test"][metric] for m in per_seed(d).values()]) for _, d in bars]
        xs = np.arange(len(bars))
        ax.bar(xs, [m for m, _ in stats_], yerr=[s for _, s in stats_], color=colors[:len(bars)], capsize=3, width=0.65)
        for x, (m, _) in zip(xs, stats_):
            ax.text(x, m, f"{m:.3f}", ha="center", va="bottom", fontsize=8)
        ax.set_xticks(xs, labels=[n for n, _ in bars], fontsize=7.5)
        style(ax, "", title, f"Test {title}")
    fig.tight_layout()
    fig.savefig(out / "boosting_attack.png", dpi=150)
    plt.close(fig)


def plot_update_norms(results: Path, out: Path, malicious_id: int) -> None:
    run_dirs_ = [results / "E3" / "iid"] + sorted((results / "E5").glob("flip*"), key=lambda p: int(p.name.removeprefix("flip")))
    run_dirs_ = [d for d in run_dirs_ if list(d.glob("seed_*/update_norms.csv"))]
    if not run_dirs_:
        return
    fig, axes = plt.subplots(1, len(run_dirs_), figsize=(3.4 * len(run_dirs_), 3.6), sharey=True)
    for ax, run_dir in zip(np.atleast_1d(axes), run_dirs_):
        rows = [r for p in run_dir.glob("seed_*/update_norms.csv") for r in csv.DictReader(open(p, encoding="utf-8"))]
        rounds = sorted({int(r["round"]) for r in rows})
        for color, (name, keep) in zip(SERIES_COLORS, ((f"Client {malicious_id}", lambda r: int(r["partition_id"]) == malicious_id),
                                                        ("Other clients", lambda r: int(r["partition_id"]) != malicious_id))):
            ax.plot(rounds, [np.mean([float(r["update_norm"]) for r in rows if int(r["round"]) == rd and keep(r)]) for rd in rounds],
                    color=color, linewidth=2, marker="o", markersize=4, label=name)
        style(ax, "Round", "Update L2 norm", label(results, run_dir))
        ax.set_yscale("log")
    np.atleast_1d(axes)[0].legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out / "update_norms.png", dpi=150)
    plt.close(fig)


def mean_confusion(run_dir: Path, split: str = "test") -> np.ndarray:
    seeds = per_seed(run_dir).values()
    return np.mean([[[m[split]["tn"], m[split]["fp"]], [m[split]["fn"], m[split]["tp"]]] for m in seeds], axis=0)


def plot_confusion_matrices(results: Path, out: Path) -> None:
    runs = run_dirs(results)
    columns = 6
    rows = -(-len(runs) // columns)
    fig, axes = plt.subplots(rows, columns, figsize=(2.6 * columns, 2.5 * rows), squeeze=False)
    for ax in axes.flat[len(runs):]:
        ax.axis("off")
    for ax, run_dir in zip(axes.flat, runs):
        matrix = mean_confusion(run_dir)
        ax.imshow(np.log1p(matrix), cmap="Blues", vmin=0, vmax=np.log1p(matrix.sum() / 2))
        for i in range(2):
            for j in range(2):
                color = "white" if matrix[i][j] > 100 else "#1f2328"
                ax.text(j, i, f"{matrix[i][j]:,.1f}".removesuffix(".0"), ha="center", va="center", color=color, fontsize=10)
        ax.set_xticks([0, 1], labels=["Normal", "Attack"], fontsize=8)
        ax.set_yticks([0, 1], labels=["Normal", "Attack"], fontsize=8)
        ax.set_title(label(results, run_dir), fontsize=10)
    fig.supxlabel("Predicted", fontsize=10)
    fig.supylabel("Actual", fontsize=10)
    fig.tight_layout()
    fig.savefig(out / "confusion_matrices.png", dpi=150)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Compile all experiment results into tables and figures.")
    parser.add_argument("--results", type=Path, default=project_path("results_dir"))
    args = parser.parse_args()
    results = args.results
    malicious_id = int(DataPackage.open(project_path("data_package")).config["poisoning"]["malicious_client_id"])
    out = results / "figures"
    out.mkdir(parents=True, exist_ok=True)

    rows = summary_rows(results)
    comparisons = [c for c in (paired_comparison(results, *p) for p in comparison_plan(results)) if c]
    traffic = traffic_rows(results)
    write_csv(rows, results / "summary_all.csv")
    write_csv(comparisons, results / "comparisons.csv")
    write_csv(traffic, results / "traffic.csv")
    (results / "summary.md").write_text(markdown(rows, comparisons, traffic), encoding="utf-8")
    plot_learning_curves(results, out)
    plot_poisoning(results, out)
    plot_update_norms(results, out, malicious_id)
    plot_boosting(results, out)
    plot_confusion_matrices(results, out)
    print(f"Wrote {results / 'summary.md'} and figures in {out}")


if __name__ == "__main__":
    main()
