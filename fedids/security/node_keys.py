import argparse
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from fedids.config import project_path, resolve
from fedids.data.dataset import DataPackage


def unregistered_node(client_ids: list[int]) -> int:
    return max(client_ids) + 1


def write_node_keypair(out_dir: Path, node: int) -> None:
    key = ec.generate_private_key(ec.SECP384R1())
    private_path = out_dir / f"node_{node}"
    private_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                               serialization.NoEncryption()))
    os.chmod(private_path, 0o600)
    (out_dir / f"node_{node}.pub").write_bytes(
        key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH))


def write_wrong_key(owner: int) -> Path:
    """A fresh key pair stored under the name of client `owner` in keys/wrong; its public key is not registered anywhere."""
    folder = resolve("keys") / "wrong"
    folder.mkdir(exist_ok=True)
    write_node_keypair(folder, owner)
    return folder / f"node_{owner}"


def main() -> None:
    parser = argparse.ArgumentParser(description="Create one EC key pair per SuperNode (every client in the shared config + one unregistered).")
    parser.add_argument("--out", type=Path, default=resolve("keys"))
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    client_ids = DataPackage.open(project_path("data_package")).client_ids
    for node in [*client_ids, unregistered_node(client_ids)]:
        write_node_keypair(args.out, node)
        print(f"node_{node} / node_{node}.pub")


if __name__ == "__main__":
    main()
