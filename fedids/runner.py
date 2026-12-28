import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from fedids.config import PROJECT_ROOT, project_path
from fedids.data.dataset import CONFIG_FILE, DataPackage
from fedids.data.partition import require_partitions
from fedids.security.pcap_report import summarize

COMPOSE = ["docker", "compose", "-f", str(PROJECT_ROOT / "docker" / "compose.yml")]
ALL_PROFILES = ["--profile", "capture", "--profile", "negative"]
SUPERLINK = "fedids-superlink-1"
FLWR = str(Path(sys.executable).with_name("flwr"))
APP_FOLDER = PROJECT_ROOT / ".flwr" / "app"


@dataclass(frozen=True)
class Run:
    experiment: str
    name: str
    secure: bool = True
    scheme: str = "iid"
    aggregation: str = "fedavg"
    poison_rate: float = 0.0
    attack_scale: float = 1.0

    @property
    def connection(self) -> str:
        return "tls" if self.secure else "local"

    @property
    def env_file(self) -> Path:
        return PROJECT_ROOT / "docker" / ("tls.env" if self.secure else "insecure.env")


def package_mounts(root: Path | None = None) -> dict[str, str]:
    """Tells docker/compose.yml which data package the server gets; the only place to change it is config/common.yaml."""
    root = root or project_path("data_package")
    if not root.is_relative_to(PROJECT_ROOT):
        raise SystemExit(f"The data package must be inside the project folder, but data_package is {root}")
    files = DataPackage.open(root).config["dataset"]["files"] if (root / CONFIG_FILE).exists() else {}
    return {"DATA_PACKAGE": root.relative_to(PROJECT_ROOT).as_posix(),
            "VAL_FILE": files.get("val", "veri/val.csv"), "TEST_FILE": files.get("test", "veri/test.csv")}


def flip_name(rate: float) -> str:
    return f"flip{round(rate * 100)}"


def experiment_plan(package: DataPackage) -> dict[str, list[Run]]:
    rates = [float(r) for r in package.config["poisoning"]["flip_rates"]]
    attacked = [("clean", 0.0)] + [(flip_name(r), r) for r in rates]
    boost = float(len(package.client_ids))
    return {
        "E2": [Run("E2", "iid", secure=False)],
        "E3": [Run("E3", "iid")],
        "E4": [Run("E4", "noniid", scheme="noniid")],
        "E5": [Run("E5", flip_name(r), poison_rate=r) for r in rates],
        "E6": [Run("E6", f"{agg}_{label}", aggregation=agg, poison_rate=rate)
               for agg in ("median", "clip") for label, rate in attacked],
        # Extra (beyond the required matrix): the same single malicious client also scales its update by the
        # number of clients (model replacement), the strongest thing one authorised client can do to FedAvg.
        "E7": [Run("E7", f"{agg}_{flip_name(max(rates))}_x{boost:g}", aggregation=agg, poison_rate=max(rates), attack_scale=boost)
               for agg in ("fedavg", "median", "clip")],
    }


class Stack:
    """Starts a fresh SuperLink + SuperNode deployment for one run and tears it down afterwards."""

    def __init__(self, run: Run, client_ids: list[int], malicious_id: int, log) -> None:
        self.run, self.client_ids, self.log = run, client_ids, log
        self.node_ids: dict[int, int] = {}
        self.env = {**os.environ, "FLWR_HOME": str(PROJECT_ROOT / ".flwr"), "PYTHONUTF8": "1", **package_mounts(),
                    f"POISON_RATE_{malicious_id}": str(run.poison_rate), f"ATTACK_SCALE_{malicious_id}": str(run.attack_scale)}
        self.compose = COMPOSE + ["--env-file", str(run.env_file)] + ALL_PROFILES

    def sh(self, args: list[str], check: bool = True, timeout: float | None = None) -> subprocess.CompletedProcess:
        result = subprocess.run(args, cwd=PROJECT_ROOT, env=self.env, capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=timeout)
        if check and result.returncode != 0:
            raise RuntimeError(f"{' '.join(args)} failed ({result.returncode}):\n{result.stdout}\n{result.stderr}")
        return result

    def down(self) -> None:
        self.sh(self.compose + ["down", "-v", "--remove-orphans"], check=False)

    def list_nodes(self) -> list[dict] | None:
        listed = self.sh([FLWR, "supernode", "list", self.run.connection, "--format", "json"], check=False)
        try:
            reply = json.loads(listed.stdout)
        except json.JSONDecodeError:
            return None
        return reply.get("nodes", []) if reply.get("success") else None

    def wait_for_superlink(self, timeout: float = 60) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.list_nodes() is not None:
                return
            time.sleep(2)
        raise TimeoutError("SuperLink did not answer the Control API in time")

    def online_nodes(self) -> int:
        return sum(1 for node in self.list_nodes() or [] if node.get("status") == "online")

    def start(self, capture_name: str | None) -> None:
        self.down()
        self.sh(self.compose + ["up", "-d", "superlink"])
        if capture_name:
            self.env["CAPTURE_NAME"] = capture_name
            self.sh(self.compose + ["up", "-d", "capture"])
        self.wait_for_superlink()
        if self.run.secure:
            self.node_ids = {client_id: self.register(PROJECT_ROOT / "keys" / f"node_{client_id}.pub") for client_id in self.client_ids}
        self.sh(self.compose + ["up", "-d"] + [f"supernode-{i}" for i in self.client_ids])
        if self.run.secure:
            self.wait_for_nodes()
        else:
            time.sleep(10)

    def register(self, public_key: Path) -> int:
        reply = json.loads(self.sh([FLWR, "supernode", "register", str(public_key), "tls", "--format", "json"]).stdout)
        if not reply.get("success"):
            raise RuntimeError(f"Registering {public_key.name} failed: {reply}")
        return int(reply["node-id"])

    def wait_for_nodes(self, timeout: float = 120) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.online_nodes() >= len(self.client_ids):
                return
            time.sleep(3)
        raise TimeoutError("Not all SuperNodes came online")

    def train(self, run_config: str, timeout: float) -> float:
        started = time.perf_counter()
        result = self.sh([FLWR, "run", str(PROJECT_ROOT), self.run.connection, "--stream", "--run-config", run_config],
                         check=False, timeout=timeout)
        self.log(result.stdout + result.stderr)
        return time.perf_counter() - started

    def superlink_streams(self) -> list[list[str]]:
        logs = self.sh(["docker", "logs", "--timestamps", SUPERLINK], check=False)
        return [logs.stdout.splitlines(), logs.stderr.splitlines()]

    def superlink_mark(self) -> list[int]:
        """How many lines each stream of the SuperLink log has now; pass it to superlink_log to get only what follows."""
        return [len(stream) for stream in self.superlink_streams()]

    def superlink_log(self, mark: list[int] | None = None) -> str:
        """The SuperLink log after `mark`, oldest line first.

        New lines are counted instead of selected with `docker logs --since`, because the clock of the Docker machine can
        run several seconds behind this computer's and a short test then loses all of its lines.
        """
        lines = [line for stream, seen in zip(self.superlink_streams(), mark or [0, 0]) for line in stream[seen:]]
        return "\n".join(sorted(lines, key=lambda line: line.split(" ", 1)[0]))

    def save_logs(self, path: Path) -> None:
        path.write_text(self.sh(self.compose + ["logs", "--no-color", "--timestamps"], check=False).stdout, encoding="utf-8")


def stage_app(target: Path = APP_FOLDER) -> Path:
    """Copies just the app (pyproject.toml, fedids/, config/) and returns the copy, for live runs that must start quickly.

    `flwr run .` visits every file of the project, .venv included, before it packs the same few files; that takes half a minute.
    """
    shutil.rmtree(target, ignore_errors=True)
    target.mkdir(parents=True)
    shutil.copy2(PROJECT_ROOT / "pyproject.toml", target)
    for folder in ("fedids", "config"):
        shutil.copytree(PROJECT_ROOT / folder, target / folder, ignore=shutil.ignore_patterns("__pycache__"))
    return target


def run_config_string(run: Run, seed: int, rounds: int, output_dir: str, local_epochs: int = 0) -> str:
    """0 rounds or 0 local epochs means: use the value in the shared JSON."""
    values = {"experiment": run.experiment, "run-name": run.name, "seed": seed, "num-server-rounds": rounds, "local-epochs": local_epochs,
              "partition-scheme": run.scheme, "aggregation": run.aggregation, "clip-norm": 0.0, "output-dir": output_dir}
    return " ".join(f"{k}={json.dumps(v)}" for k, v in values.items())


def wait_for_metrics(path: Path, since: float, timeout: float = 120) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and path.stat().st_mtime >= since:
            return True
        time.sleep(2)
    return False


def execute(run: Run, seed: int, package: DataPackage, args: argparse.Namespace) -> bool:
    out_dir = PROJECT_ROOT / args.output_dir / run.experiment / run.name / f"seed_{seed}"
    metrics = out_dir / "metrics.json"
    if metrics.exists() and not args.force:
        print(f"skip  {run.experiment}/{run.name}/seed_{seed} (already done)")
        return True
    require_partitions(package, project_path("processed_dir"), seed, run.scheme)
    out_dir.mkdir(parents=True, exist_ok=True)
    log_file = out_dir / "runner.log"
    log_file.write_text("", encoding="utf-8")

    def log(text: str) -> None:
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(text.rstrip() + "\n")

    capture = f"{run.experiment}_{run.name}_seed{seed}" if args.capture and run.experiment in args.capture else None
    stack = Stack(run, package.client_ids, int(package.config["poisoning"]["malicious_client_id"]), log)
    print(f"start {run.experiment}/{run.name}/seed_{seed} ({run.connection}, poison {run.poison_rate}, scale {run.attack_scale:g})", flush=True)
    started_at, elapsed, ok = time.time(), 0.0, False
    try:
        stack.start(capture)
        elapsed = stack.train(run_config_string(run, seed, args.rounds, args.output_dir), args.timeout)
        ok = wait_for_metrics(metrics, started_at)
        stack.save_logs(out_dir / "compose.log")
    except (RuntimeError, TimeoutError, subprocess.TimeoutExpired) as error:
        elapsed = time.time() - started_at
        log(f"runner error after {elapsed:.0f} s: {error}")
        stack.save_logs(out_dir / "compose.log")
    finally:
        stack.down()
    previous = out_dir / "runner.json"
    earlier = json.loads(previous.read_text(encoding="utf-8")) if previous.exists() else {}
    record = {"connection": run.connection, "poison_rate": run.poison_rate, "attack_scale": run.attack_scale,
              "flwr_run_seconds": elapsed}
    if capture and ok:
        pcap = PROJECT_ROOT / "evidence" / "pcap" / f"{capture}.pcap"
        record["traffic"] = {**summarize(pcap), "run_seconds": elapsed}
    elif "traffic" in earlier:
        record["traffic"] = earlier["traffic"]  # a rerun without capture keeps the measured traffic of the captured run
    (out_dir / "runner.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    print(f"{'done ' if ok else 'FAIL '} {run.experiment}/{run.name}/seed_{seed} in {elapsed:.0f} s", flush=True)
    return ok


def main() -> None:
    parser = argparse.ArgumentParser(description="Run federated experiments end to end on the Docker deployment.")
    parser.add_argument("experiments", nargs="+", help="E2 E3 E4 E5 E6, or 'all'")
    parser.add_argument("--seeds", nargs="+", type=int, help="Defaults to the JSON repeats")
    parser.add_argument("--only", nargs="+", help="Limit to these run names, e.g. flip30 median_clean")
    parser.add_argument("--rounds", type=int, default=0, help="0 uses the JSON num_rounds")
    parser.add_argument("--output-dir", default=str(project_path("results_dir").relative_to(PROJECT_ROOT).as_posix()))
    parser.add_argument("--capture", nargs="*", default=[], help="Experiments whose traffic is captured, e.g. E2 E3")
    parser.add_argument("--timeout", type=float, default=600, help="Seconds before a run counts as hung (a normal run takes ~150 s)")
    parser.add_argument("--retries", type=int, default=2,
                        help="Restart a failed or hung run from a clean deployment this many times. Flower 1.44's SQLite state "
                             "occasionally reports 'database is locked' while storing a client update; the round then never "
                             "completes. A retry repeats the identical seeded run, so results are unaffected.")
    parser.add_argument("--force", action="store_true", help="Rerun even if metrics.json exists")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    package = DataPackage.open(project_path("data_package"))
    plan = experiment_plan(package)
    names = list(plan) if args.experiments == ["all"] else args.experiments
    seeds = args.seeds or [int(s) for s in package.config["seeds"]["repeats_E3_E6"]]
    runs = [(run, seed) for name in names for run in plan[name] for seed in seeds
            if not args.only or run.name in args.only]
    if args.dry_run:
        for run, seed in runs:
            print(run, seed)
        return
    def with_retries(run: Run, seed: int) -> bool:
        for attempt in range(args.retries + 1):
            if attempt:
                print(f"retry {run.experiment}/{run.name}/seed_{seed} (attempt {attempt + 1})", flush=True)
            if execute(run, seed, package, args):
                return True
        return False

    failures = [f"{run.experiment}/{run.name}/seed_{seed}" for run, seed in runs if not with_retries(run, seed)]
    print(f"{len(runs) - len(failures)}/{len(runs)} runs finished" + (f"; failed: {failures}" if failures else ""))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
