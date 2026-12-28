"""Step-by-step live demo for the oral defence: TLS SuperLink, registered SuperNodes, training, refusals, capture.

Every step prints the equivalent manual command first, so each one can also be typed by hand. With --pause the
demo waits for Enter between steps.
"""

import argparse
import json
import subprocess
import sys
import time

from fedids.config import PROJECT_ROOT, project_path
from fedids.data.dataset import DataPackage
from fedids.data.partition import require_partitions
from fedids.runner import FLWR, Run, Stack, run_config_string, stage_app
from fedids.security import auth_probe, tls_evidence
from fedids.security.auth_suite import ACTIVATION_REFUSED, KEYS, evidence_line, revoke
from fedids.security.node_keys import unregistered_node, write_wrong_key
from fedids.security.pcap_annotate import convert
from fedids.security.pcap_report import summarize


class Demo:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.package = DataPackage.open(project_path("data_package"))
        self.client_ids = self.package.client_ids
        self.malicious = int(self.package.config["poisoning"]["malicious_client_id"])
        run = Run("DEMO", args.name, poison_rate=args.poison_rate, aggregation=args.aggregation)
        self.stack = Stack(run, self.client_ids, self.malicious, print)
        self.step_no = 0

    def step(self, title: str, command: str = "") -> None:
        self.step_no += 1
        print(f"\n{'=' * 78}\n[{self.step_no}] {title}")
        if command:
            print(f"    $ {command}")
        if self.args.pause:
            input("    (Enter) ")

    def show(self, args: list[str]) -> str:
        result = self.stack.sh(args, check=False)
        print((result.stdout + result.stderr).rstrip())
        return result.stdout + result.stderr

    def start(self) -> None:
        require_partitions(self.package, project_path("processed_dir"), self.args.seed, self.stack.run.scheme)
        compose = "docker compose -f docker/compose.yml --env-file docker/tls.env"
        self.step("Clean start: SuperLink with TLS (own CA) and SuperNode authentication on",
                  f"{compose} up -d superlink")
        self.stack.down()
        self.stack.sh(self.stack.compose + ["up", "-d", "superlink"])
        if self.args.capture:
            self.stack.env["CAPTURE_NAME"] = self.args.name
            self.stack.sh(self.stack.compose + ["up", "-d", "capture"])
            print(f"    tcpdump is capturing to evidence/pcap/{self.args.name}.pcap")
        self.stack.wait_for_superlink()
        print("    SuperLink answers the Control API over TLS.")

        self.step("Server certificate as the clients see it (verification on, never disabled)")
        for row in tls_evidence.handshake_checks("127.0.0.1", 8000):
            seen = f"{row['tls_version']} {row['cipher_suite']}" if row["accepted"] else row["error"]
            print(f"    {row['check']:<30} trusted CA={row['trusted_ca']:<26} name={row['server_name']:<13} -> {seen}")

        self.step("Register the public key of every authorised client", "flwr supernode register keys/node_<i>.pub tls")
        for client_id in self.client_ids:
            self.stack.node_ids[client_id] = self.stack.register(PROJECT_ROOT / "keys" / f"node_{client_id}.pub")
            print(f"    node_{client_id}.pub -> node-id {self.stack.node_ids[client_id]}")

        self.step("Start the four SuperNodes (separate containers, each with its own private key)",
                  f"{compose} up -d " + " ".join(f"supernode-{i}" for i in self.client_ids))
        self.stack.sh(self.stack.compose + ["up", "-d"] + [f"supernode-{i}" for i in self.client_ids])
        self.stack.wait_for_nodes()
        self.show([FLWR, "supernode", "list", "tls"])

    def train(self) -> None:
        output_dir = "results/_demo"
        config = run_config_string(self.stack.run, self.args.seed, self.args.rounds, output_dir, self.args.local_epochs)
        self.step(f"Federated training: {self.args.rounds} rounds, {self.args.aggregation}, "
                  f"client {self.malicious} poison rate {self.args.poison_rate}",
                  f"flwr run .flwr/app tls --stream --run-config '{config}'")
        metrics = PROJECT_ROOT / output_dir / "DEMO" / self.args.name / f"seed_{self.args.seed}" / "metrics.json"
        metrics.unlink(missing_ok=True)  # otherwise a failed run would show the scores of the previous one
        subprocess.run([FLWR, "run", str(stage_app()), "tls", "--stream", "--run-config", config],
                       cwd=PROJECT_ROOT, env=self.stack.env, timeout=1800)
        deadline = time.monotonic() + 60
        while not metrics.exists() and time.monotonic() < deadline:
            time.sleep(2)
        if metrics.exists():
            test = json.loads(metrics.read_text(encoding="utf-8"))["test"]
            print("    final test: " + "  ".join(f"{k}={test[k]:.4f}" for k in ("accuracy", "precision", "attack_recall", "f1", "fpr")))
            print(f"    outputs (history.csv, rounds/round_XX.pt, confusion_matrix.png): {metrics.parent.relative_to(PROJECT_ROOT)}")
        else:
            print("    TRAINING FAILED: no result file was written; the reason is in the output above.")

    def intruder(self, key: str, client_id: int | None = None) -> str:
        self.stack.env.update({"INTRUDER_KEY": key, "INTRUDER_PARTITION": str(client_id or self.client_ids[0])})
        result = self.stack.sh(self.stack.compose + ["run", "--rm", "intruder"], check=False, timeout=240)
        return result.stdout + result.stderr

    def refusals(self) -> None:
        outsider = unregistered_node(self.client_ids)
        self.step(f"Negative: node_{outsider} has a key pair but its public key was never registered",
                  "docker compose ... --profile negative run --rm intruder")
        mark = self.stack.superlink_mark()
        line = evidence_line(self.intruder(f"keys/node_{outsider}"), ("Failed to activate", "code: 2004"))
        print(f"    SuperNode: {line}")
        print(f"    SuperLink: {evidence_line(self.stack.superlink_log(mark), ACTIVATION_REFUSED)[:160]}")

        self.step(f"Negative: node_{outsider} tries to register itself without the administrator token",
                  "docker compose ... --profile negative run --rm intruder python -m fedids.security.admin_probe")
        probe = self.stack.sh(self.stack.compose + ["run", "--rm", "intruder", "python", "-m", "fedids.security.admin_probe"], check=False)
        print("\n".join(f"    {line}" for line in probe.stdout.splitlines() if line.startswith(("PASS", "FAIL"))))

        self.wrong_key()
        self.revoked()

        self.step("Negative: the SuperLink presents a certificate from an untrusted (rogue) CA",
                  "SERVER_CERT_DIR=certificates/rogue docker compose ... up -d --force-recreate superlink")
        self.stack.env["SERVER_CERT_DIR"] = "certificates/rogue"
        self.stack.sh(self.stack.compose + ["up", "-d", "--force-recreate", "superlink"])
        time.sleep(5)
        print(f"    SuperNode: {evidence_line(self.intruder(f'keys/node_{self.client_ids[0]}'), ('CERTIFICATE_VERIFY_FAILED',))}")
        self.stack.env.pop("SERVER_CERT_DIR")

    def wrong_key(self) -> None:
        owner = self.client_ids[1]
        wrong = write_wrong_key(owner)
        self.step(f"Negative: a SuperNode set up as client {owner} holds a different private key",
                  f"INTRUDER_KEY=keys/wrong/node_{owner} INTRUDER_PARTITION={owner} docker compose ... --profile negative run --rm intruder")
        mark = self.stack.superlink_mark()
        line = evidence_line(self.intruder(f"keys/wrong/node_{owner}", owner), ("Failed to activate", "code: 2004"))
        print(f"    SuperNode: {line or 'NOT REFUSED'}")
        print(f"    SuperLink: {evidence_line(self.stack.superlink_log(mark), ACTIVATION_REFUSED)[:160]}")

        node_id = self.stack.node_ids[owner]
        self.step(f"Negative: forged and replayed requests in the name of node_{owner} (the first one is genuine)",
                  f"python -m fedids.security.auth_probe --owner-key keys/node_{owner} --other-key keys/wrong/node_{owner} --node-id {node_id}")
        for row in auth_probe.run("https://localhost:8000", PROJECT_ROOT / "certificates" / "ca.crt", KEYS / f"node_{owner}", wrong, node_id):
            print(f"    {'PASS' if row['passed'] else 'FAIL'} {row['probe']:<32} HTTP {row['status']} {row['detail']}")

    def revoked(self) -> None:
        client_id = self.client_ids[-1]
        self.step(f"Negative: the registration of client {client_id} is revoked while it is connected",
                  f"flwr supernode unregister {self.stack.node_ids[client_id]} tls")
        seen = revoke(self.stack, client_id)
        print(f"    running SuperNode: {'STILL RUNNING' if seen.exit_code is None else 'lost its connection and stopped'}")
        print(f"    restarted SuperNode: {seen.refusal or 'NOT REFUSED'}")
        print(f"    SuperLink: {evidence_line(seen.server_log, ACTIVATION_REFUSED)[:160]}")
        print(f"    same key registered again: {seen.reregister_refusal or 'NOT REFUSED'}")

    def capture_report(self) -> None:
        pcap = PROJECT_ROOT / "evidence" / "pcap" / f"{self.args.name}.pcap"
        if not (self.args.capture and pcap.exists()):
            return
        self.step("What a passive observer of this run saw", f"python -m fedids.security.pcap_report {pcap.relative_to(PROJECT_ROOT)}")
        report = summarize(pcap)
        print(f"    packets {report['tcp_packets']}, wire bytes {report['wire_bytes']:,}, TLS records {report['tls_records']}")
        print(f"    negotiated {report['tls_server_hellos']}, SNI {report['tls_client_sni']}")
        print(f"    plaintext markers {sum(report['plaintext_markers'].values())}, readable Fleet calls {len(report['plaintext_fleet_calls'])}")
        annotated = convert(pcap, pcap.with_suffix(".annotated.pcapng"), f"{pcap.name}: live demo capture (TLS)")
        print(f"    annotated for Wireshark: evidence/pcap/{annotated['annotated']} ({len(annotated['comments'])} comments)")

    def run(self) -> None:
        try:
            self.start()
            if not self.args.skip_training:
                self.train()
            self.refusals()
        finally:
            self.step("Tear down (state volume removed, so the next run starts clean)", "docker compose ... down -v")
            self.stack.down()
        self.capture_report()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--local-epochs", type=int, default=0, help="Epochs per client per round; 0 uses the JSON local_epochs")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--aggregation", choices=["fedavg", "median", "clip"], default="fedavg")
    parser.add_argument("--poison-rate", type=float, default=0.0)
    parser.add_argument("--name", default="demo")
    parser.add_argument("--capture", action="store_true", help="Record the run with tcpdump and summarise it afterwards")
    parser.add_argument("--skip-training", action="store_true")
    parser.add_argument("--pause", action="store_true", help="Wait for Enter before every step")
    sys.stdout.reconfigure(line_buffering=True)  # keep step headers in order with the streamed training output
    Demo(parser.parse_args()).run()


if __name__ == "__main__":
    main()
