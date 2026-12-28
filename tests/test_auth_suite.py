from types import SimpleNamespace

import pytest

from fedids.security.auth_suite import ACTIVATION_REFUSED, Suite, revoke

REFUSAL = '2026-12-28T10:00:00Z INFO [uvicorn.access] 172.19.0.6:1 - "POST /v1/fleet/activate-node HTTP/1.1" 412'


@pytest.mark.parametrize("server_log, passed", [(REFUSAL, True), ("", False)])
def test_refusal_passes_only_with_a_line_in_the_server_log(tmp_path, server_log, passed):
    suite = Suite(tmp_path, [1, 2, 3, 4])
    suite.record("negative", "unregistered_node_5", "refused", True, "exit 1", "client output", server_log, ACTIVATION_REFUSED)
    assert suite.results[0]["passed"] is passed
    assert suite.results[0]["server_evidence"] == server_log


def test_certificate_refusal_needs_no_server_line(tmp_path):
    suite = Suite(tmp_path, [1, 2, 3, 4])
    suite.record("tls", "rogue_ca_server", "refused", True, "exit 1", "client output", "", ("certificate",))
    assert suite.results[0]["passed"] is True


class FakeStack:
    """Answers the commands of `revoke`; the client container stops with the given exit codes."""

    compose = ["compose"]
    node_ids = {4: 44}

    def __init__(self, exits, second_log="[code: 2004] Failed to activate SuperNode.", reregister='"success": false,\n"error-message": "Using SuperLink: tls\\n\\n[code: 23] Public key already in use."',
                 server_log=REFUSAL):
        self.exits, self.logs = iter(exits), iter(["terminated gracefully", second_log])
        self.reregister, self.server_log, self.commands = reregister, server_log, []

    def superlink_mark(self):
        return [0, 0]

    def superlink_log(self, mark):
        return self.server_log

    def sh(self, args, check=True):
        self.commands.append(args)
        out = ""
        if "inspect" in args:
            out = f"false {next(self.exits)}"
        elif "logs" in args:
            out = next(self.logs)
        elif "register" in args:
            out = self.reregister
        return SimpleNamespace(stdout=out, stderr="", returncode=0)


def test_revoked_client_is_dropped_refused_and_cannot_be_registered_again():
    stack = FakeStack(exits=[0, 1])
    seen = revoke(stack, 4)
    assert seen.passed and "code: 2004" in seen.refusal and seen.reregister_refusal == "[code: 23] Public key already in use."
    assert stack.commands[0][1:] == ["supernode", "unregister", "44", "tls"]


@pytest.mark.parametrize("change", [{"exits": [0, 0]}, {"exits": [0, 1], "second_log": "SuperNode ID: 44"},
                                    {"exits": [0, 1], "reregister": '"success": true'}, {"exits": [0, 1], "server_log": ""}])
def test_revocation_fails_when_any_refusal_is_missing(change):
    assert not revoke(FakeStack(**change), 4).passed
