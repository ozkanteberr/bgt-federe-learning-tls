"""Runs the real deployment for the live panel: the same commands as the manual walkthrough, one job at a time."""

import csv
import json
import re
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable
from pathlib import Path

from fedids.config import PROJECT_ROOT, project_path
from fedids.data.dataset import DataPackage
from fedids.data.partition import require_partitions
from fedids.runner import FLWR, Run, Stack, run_config_string, stage_app, wait_for_metrics
from fedids.security import auth_probe, tls_evidence
from fedids.security.auth_suite import ANSI, KEYS, evidence_line, revoke
from fedids.security.node_keys import unregistered_node, write_wrong_key

OUTPUT_DIR = "results/_demo"
RUN_NAME = "panel"
ROUND_LINE = re.compile(r"round (\d+)  (val_f1=.*)")
RUN_ID_LINE = re.compile(r"started run (\d+)")
UNKNOWN_KEY = "No SuperNode found with the given public key"
QUIET = ("list", "logs", "ps", "inspect")  # polling calls that would flood the command log


class Busy(RuntimeError):
    """Another job is still running."""


class NotReady(RuntimeError):
    """The action needs a running deployment."""


def parse_round(line: str) -> dict | None:
    """Turns the per-round line of the ServerApp into numbers."""
    match = ROUND_LINE.search(ANSI.sub("", line))
    if not match:
        return None
    values = {key: float(value) for key, value in (pair.split("=") for pair in match[2].split())}
    counts = {key: int(values.pop(key)) for key in ("tn", "fp", "fn", "tp") if key in values}
    return {"round": int(match[1]), **values, **counts}


def read_history(path: Path) -> list[dict]:
    """The rounds of a finished run, in the same form as the live lines."""
    with open(path, encoding="utf-8", newline="") as f:
        return [{"round": int(row["round"]), "test_f1": float(row["test_f1"]), "test_loss": float(row["test_loss"]),
                 **{key: int(row[f"test_{key}"]) for key in ("tn", "fp", "fn", "tp")}} for row in csv.DictReader(f)]


def readable(args: list[str]) -> str:
    """The command as it would be typed in the project folder."""
    text = " ".join(f"'{a}'" if " " in a else a for a in args).replace(FLWR, "flwr")
    for profile in ("capture", "negative"):
        text = text.replace(f" --profile {profile}", "")
    return text.replace(f"{PROJECT_ROOT}\\", "").replace(f"{PROJECT_ROOT}/", "").replace(str(PROJECT_ROOT), ".").replace("\\", "/")


class PanelStack(Stack):
    """A deployment that reports the commands it runs."""

    def sh(self, args: list[str], check: bool = True, timeout: float | None = None) -> subprocess.CompletedProcess:
        if not any(word in args for word in QUIET):
            self.log(readable(args))
        return super().sh(args, check, timeout)


class Controller:
    def __init__(self, package: DataPackage) -> None:
        self.package = package
        self.client_ids = package.client_ids
        self.malicious = int(package.config["poisoning"]["malicious_client_id"])
        self.lock = threading.Lock()
        self.job: str | None = None
        self.error: str | None = None
        self.superlink = "off"  # off | starting | on | rogue
        self.nodes = {i: "off" for i in self.client_ids}  # off | registered | online | offline | revoked
        self.attack = {"poison_rate": 0.0, "attack_scale": 1.0}
        self.training: dict | None = None
        self.tests: dict[str, dict] = {}
        self.log: deque[dict] = deque(maxlen=400)
        self.sequence = 0
        self.process: subprocess.Popen | None = None
        self.run_id: str | None = None
        self.cancelled = False
        self.stack = PanelStack(Run("DEMO", RUN_NAME), self.client_ids, self.malicious, lambda text: self.write("command", text))

    # --- state -----------------------------------------------------------------------------------------------------
    def write(self, kind: str, text: str) -> None:
        self.sequence += 1
        self.log.append({"id": self.sequence, "time": time.strftime("%H:%M:%S"), "kind": kind, "text": text})

    def state(self, after: int = 0) -> dict:
        return {"job": self.job, "error": self.error, "superlink": self.superlink, "malicious": self.malicious,
                "nodes": [{"id": i, "status": status} for i, status in self.nodes.items()], "attack": self.attack,
                "training": self.training, "tests": self.tests, "log": [row for row in list(self.log) if row["id"] > after]}

    def submit(self, name: str, work: Callable[[], None], needs_system: bool = True) -> None:
        with self.lock:
            if self.job:
                raise Busy(self.job)
            if needs_system and self.superlink != "on":
                raise NotReady(name)
            self.job, self.error = name, None
        threading.Thread(target=self._run, args=(work,), daemon=True).start()

    def _run(self, work: Callable[[], None]) -> None:
        try:
            work()
        except Exception as error:  # a job must never end silently: the panel shows the reason
            self.error = str(error)[-1500:]
            self.write("error", self.error)
            if self.superlink == "starting":
                self.superlink = "off"
        finally:
            self.job = None

    # --- deployment ------------------------------------------------------------------------------------------------
    def start(self) -> None:
        self._reset("starting")
        self._deploy()

    def _deploy(self) -> None:
        """A clean server with an empty registration list, then the four clients. Results already on the page stay."""
        self.superlink, self.stack.node_ids = "starting", {}
        self.nodes = {i: "off" for i in self.client_ids}
        self.write("info", "Temiz başlangıç: önceki sunucu ve kayıt listesi siliniyor")
        self.stack.down()
        self.stack.env.pop("SERVER_CERT_DIR", None)
        self.write("info", "Sunucu TLS ve istemci doğrulamasıyla açılıyor")
        self.stack.sh(self.stack.compose + ["up", "-d", "superlink"])
        self.stack.wait_for_superlink()
        self.superlink = "on"
        for client_id in self.client_ids:
            self.stack.node_ids[client_id] = self.stack.register(PROJECT_ROOT / "keys" / f"node_{client_id}.pub")
            self.nodes[client_id] = "registered"
        self.write("info", "Dört açık anahtar kaydedildi, istemciler başlatılıyor")
        self._start_nodes(self.client_ids)

    def _reset(self, superlink: str) -> None:
        self.superlink, self.tests, self.training = superlink, {}, None
        self.nodes = {i: "off" for i in self.client_ids}
        self.stack.node_ids = {}

    def _stop_nodes(self, client_ids: list[int]) -> None:
        """Lets SuperNodes sign off. The server refuses to activate a node again while it still counts it as online."""
        self.stack.sh(self.stack.compose + ["stop"] + [f"supernode-{i}" for i in client_ids])
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            self.refresh_nodes()
            if all(self.nodes[i] != "online" for i in client_ids):
                return
            time.sleep(1)
        raise TimeoutError("Durdurulan istemciler sunucuda hâlâ bağlı görünüyor")

    def _start_nodes(self, client_ids: list[int]) -> None:
        self.stack.sh(self.stack.compose + ["up", "-d", "--no-deps", "--force-recreate"] + [f"supernode-{i}" for i in client_ids])
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            self.refresh_nodes()
            if all(self.nodes[i] == "online" for i in client_ids):
                break
            time.sleep(1)
        else:
            raise TimeoutError("İstemcilerin hepsi bağlanamadı")
        self.write("ok", "İstemciler bağlandı: " + ", ".join(map(str, client_ids)))

    def refresh_nodes(self) -> None:
        listed = {int(n["node-id"]): n.get("status", "offline") for n in self.stack.list_nodes() or []}
        self.nodes = {i: listed.get(self.stack.node_ids.get(i), "off") for i in self.client_ids}

    def stop(self) -> None:
        self.stack.down()
        self._reset("off")
        self.attack = {"poison_rate": 0.0, "attack_scale": 1.0}
        self.write("info", "Sistem kapatıldı, kayıt listesi silindi")

    # --- training --------------------------------------------------------------------------------------------------
    def train(self, rounds: int, local_epochs: int, aggregation: str, poison_rate: float, attack_scale: float, seed: int) -> None:
        self.cancelled, self.run_id = False, None
        self.training = {"status": "preparing", "settings": {"rounds": rounds, "local_epochs": local_epochs, "aggregation": aggregation,
                         "poison_rate": poison_rate, "attack_scale": attack_scale, "seed": seed}, "rounds": [], "seconds": None}
        try:
            self._train(rounds, local_epochs, aggregation, seed, {"poison_rate": poison_rate, "attack_scale": attack_scale})
        except Exception:
            self.training["status"] = "failed"
            raise

    def _train(self, rounds: int, local_epochs: int, aggregation: str, seed: int, attack: dict) -> None:
        self.refresh_nodes()
        if offline := [i for i, status in self.nodes.items() if status != "online"]:
            raise RuntimeError(f"Bağlı olmayan istemci var: {', '.join(map(str, offline))}. Sistemi baştan başlat.")
        run = Run("DEMO", RUN_NAME, aggregation=aggregation)
        require_partitions(self.package, project_path("processed_dir"), seed, run.scheme)
        if attack != self.attack:
            # The attack is a setting of the malicious container, not of the run, so that container is recreated.
            self.write("info", f"İstemci {self.malicious} yeni saldırı ayarıyla yeniden başlatılıyor")
            self.stack.env.update({f"POISON_RATE_{self.malicious}": str(attack["poison_rate"]),
                                   f"ATTACK_SCALE_{self.malicious}": str(attack["attack_scale"])})
            self._stop_nodes([self.malicious])
            self._start_nodes([self.malicious])
            self.attack = attack
        if self.cancelled:
            self.training["status"] = "cancelled"
            return
        command = [FLWR, "run", str(stage_app()), "tls", "--stream", "--run-config",
                   run_config_string(run, seed, rounds, OUTPUT_DIR, local_epochs)]
        self.write("command", readable(command))
        self.training["status"] = "running"
        started_at, clock = time.time(), time.perf_counter()
        # Unbuffered, otherwise the rounds would reach the page in one piece at the end of the run.
        self.process = subprocess.Popen(command, cwd=PROJECT_ROOT, env={**self.stack.env, "PYTHONUNBUFFERED": "1"}, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        for line in self.process.stdout:
            self._training_line(ANSI.sub("", line).rstrip())
        self.process.wait()
        self.process = None
        self.training["seconds"] = time.perf_counter() - clock
        if self.cancelled:
            self.training["status"] = "cancelled"
            self.write("info", "Eğitim durduruldu")
            return
        metrics = PROJECT_ROOT / OUTPUT_DIR / "DEMO" / RUN_NAME / f"seed_{seed}" / "metrics.json"
        if not wait_for_metrics(metrics, started_at, timeout=30):
            raise RuntimeError("Eğitim sonuç dosyası yazılmadan bitti; ayrıntı kayıt bölümünde")
        # The log stream may end before the last round's line arrives; the result file always has every round.
        self.training.update(status="done", rounds=read_history(metrics.with_name("history.csv")), folder=metrics.parent.relative_to(PROJECT_ROOT).as_posix())
        self.write("ok", f"Eğitim bitti: {self.training['seconds']:.0f} saniye")

    def _training_line(self, line: str) -> None:
        if match := RUN_ID_LINE.search(line):
            self.run_id = match[1]
        if row := parse_round(line):
            self.training["rounds"].append(row)
        if line.strip():
            self.write("output", line)

    def cancel(self) -> None:
        if self.job != "train":
            raise NotReady("cancel")
        self.cancelled = True
        if self.run_id:
            self.stack.sh([FLWR, "stop", self.run_id, "tls"], check=False)
        if self.process:
            self.process.terminate()

    # --- security checks ---------------------------------------------------------------------------------------------
    def intruder(self, key: str, command: tuple[str, ...] = (), client_id: int | None = None) -> str:
        self.stack.env.update({"INTRUDER_KEY": key, "INTRUDER_PARTITION": str(client_id or self.client_ids[0])})
        result = self.stack.sh(self.stack.compose + ["run", "--rm", "--no-deps", "intruder", *command], check=False, timeout=240)
        return ANSI.sub("", result.stdout + result.stderr)

    def test_certificate(self) -> None:
        rows = tls_evidence.handshake_checks("127.0.0.1", 8000)
        self.record("certificate", all(row["passed"] for row in rows), [
            f"{row['trusted_ca']} · {row['server_name']} → " +
            (f"KABUL {row['tls_version']} {row['cipher_suite']}" if row["accepted"] else f"RET {row['error']}") for row in rows])

    def test_unregistered(self) -> None:
        mark, outsider = self.stack.superlink_mark(), unregistered_node(self.client_ids)
        line = evidence_line(self.intruder(f"keys/node_{outsider}"), ("Failed to activate", "code: 2004"))
        server = evidence_line(self.stack.superlink_log(mark), (UNKNOWN_KEY,))
        self.record("unregistered", bool(line and server), [f"İstemci: {line}", f"Sunucu: {server[server.find(UNKNOWN_KEY):]}"])

    def test_self_register(self) -> None:
        output = self.intruder(f"keys/node_{unregistered_node(self.client_ids)}", ("python", "-m", "fedids.security.admin_probe"))
        rows = json.loads(evidence_line(output, ('[{"probe"',)) or "[]")
        self.record("self_register", bool(rows) and all(row["passed"] for row in rows),
                    [f"{row['probe']} → HTTP {row['status']}" for row in rows])

    def test_wrong_key(self) -> None:
        """A client set up as a registered one but with another private key, then single requests forged in its name."""
        owner = self.client_ids[1]
        wrong, mark = write_wrong_key(owner), self.stack.superlink_mark()
        line = evidence_line(self.intruder(f"keys/wrong/node_{owner}", client_id=owner), ("Failed to activate", "code: 2004"))
        server = evidence_line(self.stack.superlink_log(mark), (UNKNOWN_KEY,))
        probes = auth_probe.run("https://localhost:8000", PROJECT_ROOT / "certificates" / "ca.crt", KEYS / f"node_{owner}", wrong,
                                self.stack.node_ids[owner])
        self.record("wrong_key", bool(line and server) and all(row["passed"] for row in probes),
                    [f"İstemci: {line}", f"Sunucu: {server[server.find(UNKNOWN_KEY):]}"] + [f"{row['probe']} → HTTP {row['status']}" for row in probes])

    def test_revoked(self) -> None:
        """Flower never accepts a revoked key again, so the deployment starts over with a clean registration list afterwards."""
        client_id = self.client_ids[-1]
        self.write("info", f"İstemci {client_id} kayıt listesinden siliniyor")
        self.nodes[client_id] = "revoked"
        try:
            seen = revoke(self.stack, client_id)
            self.record("revoked", seen.passed, [
                "Çalışan istemci: " + ("BAĞLI KALDI" if seen.exit_code is None else "bağlantısı kesildi, süreci durdu"),
                f"Yeniden başlatılınca: {seen.refusal or 'REDDEDİLMEDİ'}",
                f"Aynı anahtar yeniden kaydedilince: {seen.reregister_refusal or 'REDDEDİLMEDİ'}"])
        finally:
            self._deploy()

    def test_rogue_server(self) -> None:
        """A registered client meets a server whose certificate comes from an unknown CA; the real server returns afterwards."""
        self._stop_nodes(self.client_ids)
        try:
            self.superlink = "rogue"
            self.stack.env["SERVER_CERT_DIR"] = "certificates/rogue"
            self.stack.sh(self.stack.compose + ["up", "-d", "--force-recreate", "superlink"])
            time.sleep(5)
            line = evidence_line(self.intruder(f"keys/node_{self.client_ids[0]}"), ("CERTIFICATE_VERIFY_FAILED",))
            self.record("rogue_server", bool(line), [f"İstemci: {line}"])
        finally:
            self.stack.env.pop("SERVER_CERT_DIR", None)
            self.superlink = "starting"
            self.write("info", "Gerçek sunucuya dönülüyor")
            self.stack.sh(self.stack.compose + ["up", "-d", "--force-recreate", "superlink"])
            self.stack.wait_for_superlink()
            self.superlink = "on"
            self._start_nodes(self.client_ids)

    def test_all(self) -> None:
        for test in (self.test_certificate, self.test_unregistered, self.test_self_register, self.test_wrong_key, self.test_rogue_server, self.test_revoked):
            test()

    def record(self, name: str, passed: bool, evidence: list[str]) -> None:
        self.tests[name] = {"passed": passed, "evidence": evidence, "time": time.strftime("%H:%M:%S")}
        self.write("ok" if passed else "error", f"Güvenlik denemesi {name}: {'beklendiği gibi' if passed else 'BEKLENMEYEN SONUÇ'}")


def model_choices() -> dict[str, tuple[str, Path]]:
    """Models offered for scoring a CSV; the browser sends only the key, never a path."""
    results = PROJECT_ROOT / "results"
    choices = {
        "federated": ("Federe model (TLS, 10 tur)", results / "E3/iid/seed_42/model.pt"),
        "centralized": ("Merkezi model (10 epoch)", results / "E1/seed_42/model.pt"),
        "noniid": ("Federe model, Non-IID dağılım", results / "E4/noniid/seed_42/model.pt"),
        "flipped": ("Etiketlerinin tamamı çevrilmiş istemciyle, FedAvg", results / "E5/flip100/seed_42/model.pt"),
        "collapsed": ("×4 saldırı altında FedAvg (çöken model)", results / "E7/fedavg_flip100_x4/seed_42/model.pt"),
        "median": ("×4 saldırı altında medyan savunması", results / "E7/median_flip100_x4/seed_42/model.pt"),
    }
    latest = max((results / "_demo/DEMO" / RUN_NAME).glob("seed_*/model.pt"), key=lambda p: p.stat().st_mtime, default=None)
    if latest:
        choices["latest"] = ("Panelde son eğitilen model", latest)
    return {key: (label, path) for key, (label, path) in choices.items() if path.exists()}
