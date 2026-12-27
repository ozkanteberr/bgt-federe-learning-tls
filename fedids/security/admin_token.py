import argparse
import os
import secrets
from pathlib import Path

from flwr.cli.constant import ACCESS_TOKEN_STORE_KEY, AUTHN_TYPE_STORE_KEY, REFRESH_TOKEN_STORE_KEY
from flwr.common.constant import AuthnType
from flwr.supercore.credential_store.file_credential_store import FileCredentialStore

from fedids.config import PROJECT_ROOT, resolve

TOKEN_FILE = "admin.token"


def write_token(path: Path) -> str:
    token = secrets.token_urlsafe(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(token, encoding="ascii")
    os.chmod(path, 0o600)
    return token


def store_for_cli(token: str, address: str, credentials: Path) -> None:
    """Save the token where the flwr CLI looks it up; it is stored per address and sent to that address only."""
    store = FileCredentialStore(credentials)
    store.set(AUTHN_TYPE_STORE_KEY % address, AuthnType.OIDC.encode())
    store.set(ACCESS_TOKEN_STORE_KEY % address, token.encode())
    store.set(REFRESH_TOKEN_STORE_KEY % address, b"unused")  # the CLI requires one; the SuperLink never honours it
    os.chmod(credentials, 0o600)


def main() -> None:
    parser = argparse.ArgumentParser(description="Create the administrator token that the SuperLink requires for every management command.")
    parser.add_argument("--out", type=Path, default=resolve("keys") / TOKEN_FILE)
    parser.add_argument("--address", default="127.0.0.1:8000", help="Address of the TLS connection in .flwr/config.toml")
    parser.add_argument("--credentials", type=Path, default=PROJECT_ROOT / ".flwr" / "credentials.yaml")
    args = parser.parse_args()
    store_for_cli(write_token(args.out), args.address, args.credentials)
    print(f"Wrote {args.out} (mounted into the SuperLink only) and {args.credentials} (read by the flwr CLI)")


if __name__ == "__main__":
    main()
