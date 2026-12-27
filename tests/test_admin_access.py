import base64

import pytest
import yaml
from flwr.common.constant import ACCESS_TOKEN_KEY, REFRESH_TOKEN_KEY
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from fedids.security import superlink
from fedids.security.admin_token import store_for_cli, write_token
from fedids.security.superlink import AdminTokenPlugin, LocalRuntimeOnly, read_token

TOKEN = "t" * 43


def test_only_the_administrator_token_is_accepted():
    plugin = AdminTokenPlugin(TOKEN)
    accepted, account = plugin.validate_tokens_in_metadata([(ACCESS_TOKEN_KEY, TOKEN)])
    assert accepted and account is not None
    for metadata in ([], [(ACCESS_TOKEN_KEY, "")], [(ACCESS_TOKEN_KEY, TOKEN[:-1])], [(REFRESH_TOKEN_KEY, TOKEN)]):
        assert plugin.validate_tokens_in_metadata(metadata) == (False, None)


def test_refresh_never_hands_out_a_token():
    assert AdminTokenPlugin(TOKEN).refresh_tokens([(REFRESH_TOKEN_KEY, "unused")]) == (None, None)


@pytest.mark.parametrize(("client", "runtime_status"), [("127.0.0.1", 200), ("172.19.0.7", 403)])
def test_runtime_api_answers_only_inside_the_container(client, runtime_status):
    routes = [Route(path, lambda request: PlainTextResponse("ok")) for path in ("/v1/runtime/acquire-task", "/v1/fleet/activate-node")]
    app = Starlette(routes=routes, middleware=[Middleware(LocalRuntimeOnly)])
    http = TestClient(app, client=(client, 1234))
    assert http.get("/v1/runtime/acquire-task").status_code == runtime_status
    assert http.get("/v1/fleet/activate-node").status_code == 200


def test_secure_superlink_refuses_to_start_without_a_token(monkeypatch):
    monkeypatch.setattr("sys.argv", ["superlink", "--enable-supernode-auth"])
    with pytest.raises(SystemExit, match="admin-token-file"):
        superlink.main()


def test_token_file_and_cli_store_hold_the_same_token_for_one_address(tmp_path):
    token = write_token(tmp_path / "admin.token")
    assert read_token(tmp_path / "admin.token") == token
    assert write_token(tmp_path / "other.token") != token
    store_for_cli(token, "127.0.0.1:8000", tmp_path / "credentials.yaml")
    stored = yaml.safe_load((tmp_path / "credentials.yaml").read_text(encoding="utf-8"))
    assert all("127.0.0.1:8000" in key for key in stored)
    assert token in {base64.b64decode(value).decode() for value in stored.values()}
