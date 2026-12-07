import argparse
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from fedids.config import resolve

AUTHORIZED_NODES = [1, 2, 3, 4]
UNREGISTERED_NODE = 5


def write_node_keypair(out_dir: Path, node: int) -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    private_path = out_dir / f"node_{node}"
    private_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                               serialization.NoEncryption()))
    os.chmod(private_path, 0o600)
    (out_dir / f"node_{node}.pub").write_bytes(
        key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH))


def main() -> None:
    parser = argparse.ArgumentParser(description="Create one EC key pair per SuperNode (4 authorized + 1 unregistered).")
    parser.add_argument("--out", type=Path, default=resolve("keys"))
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    for node in [*AUTHORIZED_NODES, UNREGISTERED_NODE]:
        write_node_keypair(args.out, node)
        print(f"node_{node} / node_{node}.pub")


if __name__ == "__main__":
    main()
