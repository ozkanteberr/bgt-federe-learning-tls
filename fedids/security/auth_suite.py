import argparse
import json
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from fedids.config import PROJECT_ROOT, project_path
from fedids.data.dataset import DataPackage
from fedids.runner import FLWR, Run, Stack
from fedids.security import auth_probe, tls_evidence
from fedids.security.node_keys import unregistered_node, write_wrong_key

KEYS = PROJECT_ROOT / "keys"
ACTIVATION_REFUSED = ("ApiError:2004", 'activate-node HTTP/1.1" 412')
TLS_REJECTED = ("certificate", "handshake", "SSL", "TLS")
CLIENT_SIDE_REFUSAL = ("(empty) The SuperLink logs nothing here, and that is expected: server authentication is decided by the "
                       "client. The SuperNode receives the certificate inside the encrypted TLS 1.3 handshake, fails to verify it "
                       "against certificates/ca.crt, aborts the handshake with an alert and never sends an HTTP request, so "
                       "uvicorn has no request to log.")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def evidence_line(output: str, markers: tuple[str, ...]) -> str:
    """The first log line that carries one of the expected error markers, without colour codes."""
    for line in ANSI.sub("", output).splitlines():
        if any(marker in line for marker in markers):
            return line.strip()
    return ""


def container_exit(stack: Stack, service: str, timeout: float = 120) -> tuple[int | None, str]:
    """Waits until the container of a service has stopped; returns its exit code and its log."""
    name = f"fedids-{service}-1"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = stack.sh(["docker", "inspect", name, "--format", "{{.State.Running}} {{.State.ExitCode}}"], check=False).stdout.split()
        if state and state[0] == "false":
            logs = stack.sh(["docker", "logs", name], check=False)
            return int(state[1]), ANSI.sub("", logs.stdout + logs.stderr)
        time.sleep(3)
    return None, ""


@dataclass(frozen=True)
class Revocation:
    """What happened to a client after its registration was deleted."""

    exit_code: int | None  # of the running SuperNode; None means it kept running
    first_log: str
    restart_code: int | None
    restart_log: str
    reregister: str
    server_log: str

    @property
    def refusal(self) -> str:
        return evidence_line(self.restart_log, ("Failed to activate", "code: 2004"))

    @property
    def reregister_refusal(self) -> str:
        line = evidence_line(self.reregister, ("already in use", "code: 23"))
        return line[max(line.find("[code"), 0):].rstrip('"')

    @property
    def passed(self) -> bool:
        return (self.exit_code is not None and self.restart_code not in (None, 0) and "Failed to activate" in self.restart_log
                and '"success": false' in self.reregister and bool(evidence_line(self.server_log, ACTIVATION_REFUSED)))


def revoke(stack: Stack, client_id: int) -> Revocation:
    """Deletes the registration of a running client, restarts the client and tries to register its key again."""
    service, mark = f"supernode-{client_id}", stack.superlink_mark()
    stack.sh([FLWR, "supernode", "unregister", str(stack.node_ids[client_id]), "tls"])
    exit_code, first_log = container_exit(stack, service)
    stack.sh(stack.compose + ["up", "-d", "--no-deps", "--force-recreate", service])
    restart_code, restart_log = container_exit(stack, service)
    reregister = stack.sh([FLWR, "supernode", "register", str(KEYS / f"node_{client_id}.pub"), "tls", "--format", "json"], check=False).stdout
    return Revocation(exit_code, first_log, restart_code, restart_log, reregister, ANSI.sub("", stack.superlink_log(mark)))


class Suite:
    """Runs the positive and negative SuperNode authentication and TLS checks against a fresh deployment."""

    def __init__(self, out_dir: Path, client_ids: list[int]) -> None:
        self.out_dir, self.client_ids = out_dir, client_ids
        self.results: list[dict] = []
        self.stack = Stack(Run("AUTH", "suite"), client_ids, client_ids[0], self.note)

    def note(self, text: str) -> None:
        print(text.rstrip())

    def superlink_log(self, mark: list[int] | None = None) -> str:
        return ANSI.sub("", self.stack.superlink_log(mark))

    def record(self, kind: str, name: str, expected: str, passed: bool, observed: str,
               client_log: str = "", server_log: str = "", server_markers: tuple[str, ...] = ()) -> None:
        """A refusal by the server passes only if the server's own log shows it as well."""
        if client_log or server_log:
            text = f"=== client side (SuperNode / probe output) ===\n{ANSI.sub('', client_log)}\n"
            server_text = server_log if server_log.strip() else (CLIENT_SIDE_REFUSAL if kind == "tls" else "(empty)")
            text += f"=== server side (SuperLink log for this test) ===\n{server_text}\n"
            (self.out_dir / f"{name}.log").write_text(text, encoding="utf-8")
        row = {"kind": kind, "test": name, "expected": expected, "observed": observed, "passed": bool(passed)}
        if server_markers:
            row["server_evidence"] = evidence_line(server_log, server_markers)
            if kind == "negative":
                row["passed"] = passed = bool(passed and row["server_evidence"])
        self.results.append(row)
        print(f"{'PASS' if passed else 'FAIL'}  {kind:<8} {name:<32} {observed}", flush=True)

    def intruder(self, key: str, extra_env: dict | None = None) -> subprocess.CompletedProcess:
        self.stack.env.update({"INTRUDER_KEY": key, **(extra_env or {})})
        return self.stack.sh(self.stack.compose + ["run", "--rm", "intruder"], check=False, timeout=240)

    def node_status(self) -> dict[int, str]:
        return {int(n["node-id"]): n.get("status", "") for n in self.stack.list_nodes() or []}

    def positive(self) -> None:
        listed = self.stack.list_nodes() or []
        (self.out_dir / "supernode_list.json").write_text(json.dumps(listed, indent=2), encoding="utf-8")
        server_log = self.superlink_log()
        (self.out_dir / "registered_nodes_superlink.log").write_text(server_log, encoding="utf-8")
        activations = [line for line in server_log.splitlines() if "/v1/fleet/activate-node HTTP/1.1\" 200" in line]
        status = self.node_status()
        for client_id, node_id in self.stack.node_ids.items():
            self.results.append({"kind": "positive", "test": f"registered_node_{client_id}_online",
                                 "expected": "registered key is accepted and the node is online",
                                 "observed": f"node {node_id}: {status.get(node_id)}", "passed": status.get(node_id) == "online",
                                 "server_evidence": f"{len(activations)} x activate-node HTTP 200 in registered_nodes_superlink.log"})
            print(f"{'PASS' if status.get(node_id) == 'online' else 'FAIL'}  positive registered_node_{client_id}_online "
                  f"node {node_id}: {status.get(node_id)}", flush=True)

    def tls_handshakes(self) -> None:
        tls_dir = self.out_dir.parent / "tls"
        tls_dir.mkdir(parents=True, exist_ok=True)
        rows = tls_evidence.handshake_checks("127.0.0.1", 8000)
        report = {"certificates": {name: tls_evidence.describe_certificate(tls_evidence.CERTS / rel)
                                   for name, rel in tls_evidence.CERTIFICATE_FILES.items()}, "handshakes": rows}
        (tls_dir / "tls_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        tls_evidence.write_openssl_text(tls_dir)
        for row in rows:
            seen = f"{row['tls_version']} {row['cipher_suite']}, peer {row['peer_subject']}" if row["accepted"] else row["error"]
            self.results.append({"kind": "tls", "test": f"python_client_{row['check']}",
                                 "expected": "accepted" if row["expected_accepted"] else "refused",
                                 "observed": seen, "passed": row["passed"]})
            print(f"{'PASS' if row['passed'] else 'FAIL'}  tls      python_client_{row['check']:<20} {seen}", flush=True)

    def refused_supernode(self, name: str, key: str, expected: str, partition: int | None = None) -> None:
        mark = self.stack.superlink_mark()
        result = self.intruder(key, {"INTRUDER_PARTITION": str(partition or self.client_ids[0])})
        output = result.stdout + result.stderr
        line = evidence_line(output, ("Failed to activate", "code: 2004"))
        self.record("negative", name, expected, result.returncode != 0 and bool(line),
                    f"exit {result.returncode}: {line}", output, self.superlink_log(mark), ACTIVATION_REFUSED)

    def unregistered(self) -> None:
        outsider = unregistered_node(self.client_ids)
        self.refused_supernode(f"unregistered_node_{outsider}", f"keys/node_{outsider}",
                               "a SuperNode whose public key was never registered is refused")

    def self_registration(self) -> None:
        """An outsider on the client network tries to add its own key, then to join with it."""
        outsider = unregistered_node(self.client_ids)
        victim = self.stack.node_ids[self.client_ids[0]]
        mark = self.stack.superlink_mark()
        self.stack.env["INTRUDER_KEY"] = f"keys/node_{outsider}"
        probe = self.stack.sh(self.stack.compose + [
            "run", "--rm", "intruder", "python", "-m", "fedids.security.admin_probe", "--victim", str(victim)], check=False, timeout=120)
        rows = json.loads(evidence_line(probe.stdout, ('[{"probe"',)) or "[]")
        (self.out_dir / "management_requests.json").write_text(json.dumps(rows, indent=2), encoding="utf-8")
        status = self.node_status()
        untouched = len(status) == len(self.client_ids) and set(status.values()) == {"online"}
        summary = ", ".join(f"{r['probe']}={r['status']}" for r in rows)
        self.record("negative", "outsider_management_requests",
                    "without the administrator token no key can be registered, no client removed and no run started",
                    bool(rows) and all(r["passed"] for r in rows) and untouched,
                    f"{summary}; registered nodes still {len(status)}, all online: {untouched}",
                    probe.stdout + probe.stderr, self.superlink_log(mark), ('register-node HTTP/1.1" 401',))
        self.refused_supernode(f"unapproved_node_{outsider}_after_self_registration", f"keys/node_{outsider}",
                               "the outsider is still refused after trying to register itself")

    def wrong_key(self) -> None:
        owner = self.client_ids[1]
        wrong = write_wrong_key(owner)
        self.refused_supernode(f"wrong_private_key_node_{owner}", f"keys/wrong/node_{owner}",
                               f"a SuperNode configured as client {owner} but holding a different private key is refused", owner)

        mark = self.stack.superlink_mark()
        probes = auth_probe.run("https://localhost:8000", PROJECT_ROOT / "certificates" / "ca.crt",
                                KEYS / f"node_{owner}", wrong, self.stack.node_ids[owner])
        (self.out_dir / "forged_requests.json").write_text(json.dumps(probes, indent=2), encoding="utf-8")
        summary = ", ".join(f"{p['probe']}={p['status']}" for p in probes)
        details = "\n".join(f"{p['probe']}: HTTP {p['status']} {p['detail']}" for p in probes)
        self.record("negative", "wrong_private_key_forged_requests",
                    f"Fleet API requests for node_{owner} that are not signed with its registered key get HTTP 401",
                    all(p["passed"] for p in probes), summary, details, self.superlink_log(mark), ('send-node-heartbeat HTTP/1.1" 401',))

    def revoked(self) -> None:
        revoked_id = self.client_ids[-1]
        node_id = self.stack.node_ids[revoked_id]
        seen = revoke(self.stack, revoked_id)
        self.record("negative", f"revoked_node_{revoked_id}", "dropped, refused on restart, key cannot be re-registered", seen.passed,
                    f"running node exit {seen.exit_code}, status {self.node_status().get(node_id)}; restart exit {seen.restart_code}: "
                    f"{seen.refusal}; re-register: {seen.reregister_refusal or seen.reregister.strip()}",
                    f"--- after unregister ---\n{seen.first_log}\n--- restart ---\n{seen.restart_log}\n--- re-register ---\n{seen.reregister}",
                    seen.server_log, ACTIVATION_REFUSED)

    def bad_server_certificate(self, cert_dir: str, name: str, marker: str) -> None:
        self.stack.env.update({"SERVER_CERT_DIR": cert_dir, "INTRUDER_PARTITION": str(self.client_ids[0])})
        self.stack.sh(self.stack.compose + ["up", "-d", "--force-recreate", "superlink"])
        time.sleep(5)
        mark = self.stack.superlink_mark()
        result = self.intruder(f"keys/node_{self.client_ids[0]}")
        output = result.stdout + result.stderr
        line = evidence_line(output, (marker,))
        self.record("tls", name, f"registered node refuses the server ({marker})",
                    result.returncode != 0 and bool(line), f"exit {result.returncode}: {line}", output,
                    self.superlink_log(mark), TLS_REJECTED)

    def run(self) -> list[dict]:
        try:
            self.stack.start(capture_name=None)
            self.positive()
            self.tls_handshakes()
            self.unregistered()
            self.self_registration()
            self.wrong_key()
            self.revoked()
            self.bad_server_certificate("certificates/rogue", "rogue_ca_server", "CERTIFICATE_VERIFY_FAILED")
            self.bad_server_certificate("certificates/wrong_host", "wrong_hostname_server", "Hostname mismatch")
        finally:
            self.stack.down()
        return self.results


def main() -> None:
    parser = argparse.ArgumentParser(description="Positive and negative SuperNode authentication and TLS tests on Docker.")
    parser.add_argument("--out", type=Path, default=PROJECT_ROOT / "evidence" / "auth")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    client_ids = DataPackage.open(project_path("data_package")).client_ids
    results = Suite(args.out, client_ids).run()
    (args.out / "suite.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"{sum(r['passed'] for r in results)}/{len(results)} checks passed")


if __name__ == "__main__":
    main()
