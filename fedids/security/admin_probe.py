"""Try to use the SuperLink's management interfaces the way an outsider on the client network would.

The outsider holds what every client holds (the public CA certificate) and its own, never approved, key pair.
"""

import argparse
import json
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.serialization import load_ssh_public_key
from flwr.proto.control_pb2 import ListNodesRequest, RegisterNodeRequest, StartRunRequest, UnregisterNodeRequest
from flwr.proto.runtime_pb2 import AcquireTaskRequest
from flwr.supercore.primitives.asymmetric import public_key_to_bytes


def build_probes(public_key: bytes, victim: int) -> list[tuple[str, str, object, dict, int]]:
    register = RegisterNodeRequest(public_key=public_key)
    guess = {"authorization": "Bearer " + "A" * 43}
    return [
        ("register_own_key", "/v1/control/register-node", register, {}, 401),
        ("register_with_guessed_token", "/v1/control/register-node", register, guess, 401),
        ("unregister_a_client", "/v1/control/unregister-node", UnregisterNodeRequest(node_id=victim), {}, 401),
        ("list_nodes", "/v1/control/list-nodes", ListNodesRequest(), {}, 401),
        ("start_run", "/v1/control/start-run", StartRunRequest(), {}, 401),
        ("take_serverapp_task", "/v1/runtime/acquire-task", AcquireTaskRequest(), {}, 403),
    ]


def run(base_url: str, ca_file: Path, public_key_file: Path, victim: int) -> list[dict]:
    public_key = public_key_to_bytes(load_ssh_public_key(public_key_file.read_bytes()))
    results = []
    with httpx.Client(verify=str(ca_file), timeout=10.0) as client:
        for name, path, body, headers, expected in build_probes(public_key, victim):
            response = client.post(base_url + path, content=body.SerializeToString(),
                                   headers={"content-type": "application/protobuf", **headers})
            results.append({"probe": name, "path": path, "expected_status": expected, "status": response.status_code,
                            "passed": response.status_code == expected})
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="https://superlink:8000")
    parser.add_argument("--ca", type=Path, default=Path("/app/certificates/ca.crt"))
    parser.add_argument("--public-key", type=Path, default=Path("/app/keys/node_key.pub"))
    parser.add_argument("--victim", type=int, default=1, help="Node id the outsider tries to unregister")
    args = parser.parse_args()
    rows = run(args.url, args.ca, args.public_key, args.victim)
    for row in rows:
        print(f"{'PASS' if row['passed'] else 'FAIL'}  {row['probe']:<28} HTTP {row['status']}")
    print(json.dumps(rows))


if __name__ == "__main__":
    main()
