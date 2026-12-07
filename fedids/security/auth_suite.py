import argparse
import json
import subprocess
import time
from pathlib import Path

from fedids.config import PROJECT_ROOT, project_path
from fedids.data.dataset import DataPackage
from fedids.runner import FLWR, Run, Stack
from fedids.security import auth_probe
from fedids.security.node_keys import unregistered_node

KEYS = PROJECT_ROOT / "keys"


class Suite:
    """Runs the positive and negative SuperNode authentication and TLS checks against a fresh deployment."""

    def __init__(self, out_dir: Path, client_ids: list[int]) -> None:
        self.out_dir, self.client_ids = out_dir, client_ids
        self.results: list[dict] = []
        self.stack = Stack(Run("AUTH", "suite"), client_ids, client_ids[0], self.note)

    def note(self, text: str) -> None:
        print(text.rstrip())

    def record(self, kind: str, name: str, expected: str, passed: bool, observed: str, log_text: str = "") -> None:
        if log_text:
            (self.out_dir / f"{name}.log").write_text(log_text, encoding="utf-8")
        self.results.append({"kind": kind, "test": name, "expected": expected, "observed": observed, "passed": bool(passed)})
        print(f"{'PASS' if passed else 'FAIL'}  {kind:<8} {name:<32} {observed}", flush=True)

    def intruder(self, key: str, extra_env: dict | None = None) -> subprocess.CompletedProcess:
        self.stack.env.update({"INTRUDER_KEY": key, **(extra_env or {})})
        return self.stack.sh(self.stack.compose + ["run", "--rm", "intruder"], check=False, timeout=240)

    def node_status(self) -> dict[int, str]:
        return {int(n["node-id"]): n.get("status", "") for n in self.stack.list_nodes() or []}

    def container_exit(self, service: str, timeout: float = 120) -> tuple[int | None, str]:
        name = f"fedids-{service}-1"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = self.stack.sh(["docker", "inspect", name, "--format", "{{.State.Running}} {{.State.ExitCode}}"], check=False).stdout.split()
            if state and state[0] == "false":
                logs = self.stack.sh(["docker", "logs", name], check=False)
                return int(state[1]), logs.stdout + logs.stderr
            time.sleep(3)
        return None, ""

    def positive(self) -> None:
        listed = self.stack.list_nodes() or []
        (self.out_dir / "supernode_list.json").write_text(json.dumps(listed, indent=2), encoding="utf-8")
        status = self.node_status()
        for client_id, node_id in self.stack.node_ids.items():
            self.record("positive", f"registered_node_{client_id}_online", "registered key is accepted and the node is online",
                        status.get(node_id) == "online", f"node {node_id}: {status.get(node_id)}")

    def unregistered(self) -> None:
        outsider = unregistered_node(self.client_ids)
        result = self.intruder(f"keys/node_{outsider}")
        output = result.stdout + result.stderr
        self.record("negative", f"unregistered_node_{outsider}", "activation refused",
                    result.returncode != 0 and "Failed to activate" in output, f"exit {result.returncode}", output)

    def wrong_key(self) -> None:
        owner = self.client_ids[1]
        probes = auth_probe.run("https://localhost:8000", PROJECT_ROOT / "certificates" / "ca.crt",
                                KEYS / f"node_{owner}", KEYS / f"node_{unregistered_node(self.client_ids)}", self.stack.node_ids[owner])
        (self.out_dir / "forged_requests.json").write_text(json.dumps(probes, indent=2), encoding="utf-8")
        summary = ", ".join(f"{p['probe']}={p['status']}" for p in probes)
        self.record("negative", "wrong_private_key", f"requests for node_{owner} not signed by its key get 401",
                    all(p["passed"] for p in probes), summary)

    def revoked(self) -> None:
        revoked_id = self.client_ids[-1]
        node_id = self.stack.node_ids[revoked_id]
        self.stack.sh([FLWR, "supernode", "unregister", str(node_id), "tls"])
        exit_code, first_log = self.container_exit(f"supernode-{revoked_id}")
        self.stack.sh(self.stack.compose + ["up", "-d", "--force-recreate", f"supernode-{revoked_id}"])
        restart_code, restart_log = self.container_exit(f"supernode-{revoked_id}")
        reregister = self.stack.sh([FLWR, "supernode", "register", str(KEYS / f"node_{revoked_id}.pub"), "tls", "--format", "json"], check=False)
        passed = restart_code not in (None, 0) and "Failed to activate" in restart_log and '"success": false' in reregister.stdout
        self.record("negative", f"revoked_node_{revoked_id}", "dropped, refused on restart, key cannot be re-registered", passed,
                    f"running node exit {exit_code}, restart exit {restart_code}, status {self.node_status().get(node_id)}",
                    f"--- after unregister ---\n{first_log}\n--- restart ---\n{restart_log}\n--- re-register ---\n{reregister.stdout}")

    def bad_server_certificate(self, cert_dir: str, name: str, marker: str) -> None:
        self.stack.env["SERVER_CERT_DIR"] = cert_dir
        self.stack.sh(self.stack.compose + ["up", "-d", "--force-recreate", "superlink"])
        time.sleep(5)
        result = self.intruder(f"keys/node_{self.client_ids[0]}")
        output = result.stdout + result.stderr
        self.record("tls", name, f"registered node refuses the server ({marker})",
                    result.returncode != 0 and marker in output, f"exit {result.returncode}", output)

    def run(self) -> list[dict]:
        try:
            self.stack.start(capture_name=None)
            self.positive()
            self.unregistered()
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
