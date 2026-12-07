"""Send hand-crafted Fleet API heartbeats to show how SuperNode authentication reacts."""

import argparse
import json
from base64 import b64encode
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_ssh_private_key
from flwr.proto.heartbeat_pb2 import SendNodeHeartbeatRequest
from flwr.proto.node_pb2 import Node
from flwr.supercore.primitives.asymmetric import public_key_to_bytes, sign_message

HEARTBEAT_PATH = "/v1/fleet/send-node-heartbeat"


@dataclass(frozen=True)
class Probe:
    name: str
    claimed_key: ec.EllipticCurvePrivateKey
    signing_key: ec.EllipticCurvePrivateKey
    node_id: int
    signed_timestamp: str
    sent_timestamp: str
    expected_status: int


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    return load_ssh_private_key(path.read_bytes(), password=None)


def utc_timestamp(offset: timedelta = timedelta()) -> str:
    return (datetime.now(timezone.utc) + offset).isoformat()


def build_probes(owner, other, node_id: int) -> list[Probe]:
    fresh = utc_timestamp()
    stale = utc_timestamp(timedelta(minutes=-10))
    return [
        Probe("valid", owner, owner, node_id, fresh, fresh, 200),
        Probe("forged_signature", owner, other, node_id, fresh, fresh, 401),
        Probe("stolen_node_id", other, other, node_id, fresh, fresh, 401),
        Probe("replayed_old_signature", owner, owner, node_id, stale, stale, 401),
        Probe("timestamp_swapped_after_signing", owner, owner, node_id, stale, fresh, 401),
    ]


def send(client: httpx.Client, base_url: str, probe: Probe) -> httpx.Response:
    body = SendNodeHeartbeatRequest(node=Node(node_id=probe.node_id), heartbeat_interval=30.0)
    signature = sign_message(probe.signing_key, probe.signed_timestamp.encode("ascii"))
    public_key = public_key_to_bytes(probe.claimed_key.public_key())
    headers = {
        "content-type": "application/protobuf",
        "flwr-public-key": b64encode(public_key).decode("ascii"),
        "flwr-timestamp": probe.sent_timestamp,
        "flwr-signature": b64encode(signature).decode("ascii"),
    }
    return client.post(base_url + HEARTBEAT_PATH, content=body.SerializeToString(), headers=headers)


def run(base_url: str, ca_file: Path, owner_key: Path, other_key: Path, node_id: int) -> list[dict]:
    probes = build_probes(load_private_key(owner_key), load_private_key(other_key), node_id)
    results = []
    with httpx.Client(verify=str(ca_file), timeout=10.0) as client:
        for probe in probes:
            response = send(client, base_url, probe)
            results.append({
                "probe": probe.name,
                "expected_status": probe.expected_status,
                "status": response.status_code,
                "passed": response.status_code == probe.expected_status,
                "detail": response.text[:120] if response.status_code != 200 else "",
            })
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="https://localhost:8000")
    parser.add_argument("--ca", type=Path, default=Path("certificates/ca.crt"))
    parser.add_argument("--owner-key", type=Path, required=True)
    parser.add_argument("--other-key", type=Path, required=True)
    parser.add_argument("--node-id", type=int, required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    results = run(args.url, args.ca, args.owner_key, args.other_key, args.node_id)
    for row in results:
        print(f"{row['probe']:<34} expected {row['expected_status']} got {row['status']} "
              f"{'PASS' if row['passed'] else 'FAIL'} {row['detail']}")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
