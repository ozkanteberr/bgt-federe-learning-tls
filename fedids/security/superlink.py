"""Start the Flower SuperLink with its management interfaces closed to everyone but the administrator.

Flower serves three APIs on one port: Fleet (SuperNodes), Control (register keys, start runs) and Runtime (the
ServerApp process). SuperNode authentication protects only the first. Without the checks below, anyone who reaches
the port could register their own public key and then join as an authorised client.
"""

import argparse
import hmac
import importlib
import sys
from collections.abc import Sequence
from ipaddress import ip_address
from pathlib import Path

from flwr.common.constant import ACCESS_TOKEN_KEY
from flwr.supercore.auth.typing import AccountInfo
from flwr.superlink import extensions
from flwr.superlink.auth_plugin import NoOpControlAuthnPlugin
from starlette.middleware import Middleware
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Receive, Scope, Send

Metadata = Sequence[tuple[str, str | bytes]]
RUNTIME_PREFIX = "/v1/runtime"


class AdminTokenPlugin(NoOpControlAuthnPlugin):
    """Accepts a Control API request only when it carries the administrator token."""

    def __init__(self, token: str) -> None:
        super().__init__()
        self._token = token.encode()

    def validate_tokens_in_metadata(self, metadata: Metadata) -> tuple[bool, AccountInfo | None]:
        sent = dict(metadata).get(ACCESS_TOKEN_KEY, "")
        sent = sent.encode() if isinstance(sent, str) else sent
        if not hmac.compare_digest(sent, self._token):
            return False, None
        return super().validate_tokens_in_metadata(metadata)

    def refresh_tokens(self, metadata: Metadata) -> tuple[Metadata | None, AccountInfo | None]:
        return None, None


class LocalRuntimeOnly:
    """Refuses Runtime API requests from outside this container; only the SuperLink's own ServerApp process needs it."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["path"].startswith(RUNTIME_PREFIX) and not is_loopback(scope.get("client")):
            await PlainTextResponse("The Runtime API is internal to the SuperLink.", status_code=403)(scope, receive, send)
            return
        await self.app(scope, receive, send)


def is_loopback(client: tuple[str, int] | None) -> bool:
    return client is not None and ip_address(client[0]).is_loopback


def read_token(path: Path) -> str:
    token = path.read_text(encoding="ascii").strip()
    if len(token) < 32:
        raise SystemExit(f"{path} does not contain a valid administrator token")
    return token


def main() -> None:
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--admin-token-file", type=Path)
    args, superlink_args = parser.parse_known_args()
    # The package re-exports a function under the module's name, so the module itself is fetched by its full path.
    flower_superlink = importlib.import_module("flwr.superlink.cli.flower_superlink")
    if args.admin_token_file:
        plugin = AdminTokenPlugin(read_token(args.admin_token_file))
        flower_superlink.load_control_authn_plugin = lambda: plugin
    elif "--insecure" not in superlink_args:
        raise SystemExit("--admin-token-file is required unless the SuperLink runs with --insecure")
    extensions.get_middleware = lambda: [Middleware(LocalRuntimeOnly)]
    sys.argv = ["flower-superlink", *superlink_args]
    flower_superlink.flower_superlink()


if __name__ == "__main__":
    main()
