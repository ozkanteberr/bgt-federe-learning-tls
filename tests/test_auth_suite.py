import pytest

from fedids.security.auth_suite import ACTIVATION_REFUSED, Suite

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
