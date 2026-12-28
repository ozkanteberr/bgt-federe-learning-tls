import threading
from types import SimpleNamespace

import pytest
import torch
from fastapi.testclient import TestClient

from fedids.data.partition import write_partitions
from fedids.model import build_mlp
from fedids.panel import controller as controller_module
from fedids.panel import server
from fedids.panel.controller import Controller, parse_round, read_history, readable

HEADERS = {"x-fedids-panel": "1"}
TRAINING = {"rounds": 3, "local_epochs": 1, "aggregation": "fedavg", "poison_rate": 0.0, "attack_scale": 1.0, "seed": 42}


@pytest.fixture
def panel(synthetic_package, tmp_path, monkeypatch):
    synthetic_package.config["poisoning"] = {"malicious_client_id": 1, "flip_rates": [0.3]}
    path = tmp_path / "model.pt"
    torch.save(build_mlp(synthetic_package.input_dim, [8, 4]).state_dict(), path)
    monkeypatch.setattr(server, "model_choices", lambda: {"m": ("Model", path)})
    controller = Controller(synthetic_package)
    app = server.create_app(controller, synthetic_package, 8090, tmp_path / "predictions")
    return controller, TestClient(app, base_url="http://127.0.0.1:8090")


def test_round_line_of_the_server_app_is_parsed():
    line = ("\x1b[92mINFO\x1b[0m : round 3  val_f1=0.9905 val_fpr=0.0016  test_f1=0.9897 test_recall=0.9812 test_fpr=0.0016  "
            "test_loss=0.0496 tn=2496 fp=4 fn=47 tp=2453")
    assert parse_round(line) == {"round": 3, "val_f1": 0.9905, "val_fpr": 0.0016, "test_f1": 0.9897, "test_recall": 0.9812,
                                 "test_fpr": 0.0016, "test_loss": 0.0496, "tn": 2496, "fp": 4, "fn": 47, "tp": 2453}
    assert parse_round("INFO : [ROUND 3/3]") is None


def test_commands_are_shown_relative_to_the_project():
    shown = readable([controller_module.FLWR, "run", str(controller_module.PROJECT_ROOT), "tls", "--run-config", "seed=42 rounds=3"])
    assert shown == "flwr run . tls --run-config 'seed=42 rounds=3'"


def test_other_pages_cannot_use_the_panel(panel):
    controller, client = panel
    assert client.post("/api/start").status_code == 403
    assert client.get("/api/state", headers={"host": "evil.example"}).status_code == 403
    assert controller.job is None


def test_training_and_security_checks_need_a_running_system(panel):
    _, client = panel
    assert client.post("/api/train", json=TRAINING, headers=HEADERS).status_code == 409
    assert client.post("/api/test/unregistered", headers=HEADERS).status_code == 409


@pytest.mark.parametrize("change", [{"rounds": 0}, {"local_epochs": 0}, {"aggregation": "krum"}, {"poison_rate": 1.5}])
def test_training_settings_are_validated(panel, change):
    controller, client = panel
    controller.superlink = "on"
    assert client.post("/api/train", json={**TRAINING, **change}, headers=HEADERS).status_code == 422


def test_only_one_job_runs_and_failures_are_reported(panel):
    controller, client = panel
    release = threading.Event()

    def failing_job():
        release.wait(5)
        raise RuntimeError("docker is not running")

    controller.submit("start", failing_job, needs_system=False)
    assert client.post("/api/stop", headers=HEADERS).status_code == 409
    worker = next(t for t in threading.enumerate() if getattr(t, "_target", None) == controller._run)
    release.set()
    worker.join(5)
    state = client.get("/api/state").json()
    assert state["job"] is None and state["error"] == "docker is not running"


def test_uploaded_file_is_scored_and_predictions_can_be_downloaded(panel, synthetic_package):
    _, client = panel
    raw = synthetic_package.split_path("test").read_bytes()
    reply = client.post("/api/evaluate", params={"model": "m", "name": "../hoca verisi.csv"}, content=raw, headers=HEADERS)
    result = reply.json()
    assert reply.status_code == 200 and result["rows"] == 10
    assert result["predictions"] == "hoca_verisi.csv"
    assert client.get(f"/api/predictions/{result['predictions']}").status_code == 200
    assert client.get("/api/predictions/..%5Cmodel.pt").status_code == 404


def test_unusable_file_and_unknown_model_are_refused(panel):
    _, client = panel
    reply = client.post("/api/evaluate", params={"model": "m"}, content=b"a,b\n1,2\n", headers=HEADERS)
    assert reply.status_code == 422 and reply.json()["detail"]["reason"] == "missing_columns"
    assert client.post("/api/evaluate", params={"model": "../../x"}, content=b"", headers=HEADERS).status_code == 404


def test_page_loads_only_its_own_files(panel):
    _, client = panel
    page = client.get("/")
    assert page.status_code == 200 and "script-src 'self'" in page.headers["content-security-policy"]
    assert "http://" not in page.text and "https://" not in page.text
    assert client.get("/static/panel.js").status_code == client.get("/static/panel.css").status_code == 200
    assert client.get("/static/server.py").status_code == 404


def test_training_refuses_to_start_while_a_client_is_offline(panel, monkeypatch):
    controller, _ = panel
    controller.stack.node_ids = {1: 11, 2: 12, 3: 13, 4: 14}
    monkeypatch.setattr(controller.stack, "list_nodes", lambda: [{"node-id": str(n), "status": "online"} for n in (11, 12, 13)])
    with pytest.raises(RuntimeError, match="4"):
        controller.train(**TRAINING)
    assert controller.training["status"] == "failed"


def test_finished_run_is_read_from_its_history_file(tmp_path):
    path = tmp_path / "history.csv"
    path.write_text("round,val_f1,test_loss,test_f1,test_tn,test_fp,test_fn,test_tp\n0,0.1,0.7,0.6,0,5,1,4\n1,0.9,0.1,0.95,5,0,1,4\n", encoding="utf-8")
    assert read_history(path)[-1] == {"round": 1, "test_f1": 0.95, "test_loss": 0.1, "tn": 5, "fp": 0, "fn": 1, "tp": 4}


def test_training_runs_from_the_button_to_the_result(panel, synthetic_package, tmp_path, monkeypatch):
    controller, _ = panel
    write_partitions(synthetic_package, tmp_path / "processed", TRAINING["seed"])
    monkeypatch.setattr(controller_module, "project_path", lambda key: tmp_path / "processed")
    monkeypatch.setattr(controller, "refresh_nodes", lambda: controller.nodes.update({i: "online" for i in controller.client_ids}))
    monkeypatch.setattr(controller_module, "stage_app", lambda: tmp_path)
    monkeypatch.setattr(controller_module, "wait_for_metrics", lambda *args, **kwargs: True)
    monkeypatch.setattr(controller_module, "read_history", lambda path: [{"round": 3}])
    process = SimpleNamespace(stdout=["INFO : started run 77\n", "INFO : round 1  val_f1=0.9 test_f1=0.9 test_loss=0.1\n"], wait=lambda: 0)
    monkeypatch.setattr(controller_module.subprocess, "Popen", lambda *args, **kwargs: process)
    controller.train(**TRAINING)
    assert controller.training["status"] == "done" and controller.training["rounds"] == [{"round": 3}]
    assert controller.run_id == "77"


def prepare_wrong_key(controller, monkeypatch, client_line, forged_status):
    controller.stack.node_ids = {2: 22}
    monkeypatch.setattr(controller_module, "write_wrong_key", lambda owner: f"wrong_{owner}")
    monkeypatch.setattr(controller.stack, "superlink_mark", lambda: [0, 0])
    monkeypatch.setattr(controller.stack, "superlink_log", lambda mark: f"exception: {controller_module.UNKNOWN_KEY}.")
    monkeypatch.setattr(controller.stack, "sh", lambda *args, **kwargs: SimpleNamespace(stdout=client_line, stderr=""))
    rows = [{"probe": "valid", "status": 200, "passed": True},
            {"probe": "forged_signature", "status": forged_status, "passed": forged_status == 401}]
    monkeypatch.setattr(controller_module.auth_probe, "run", lambda url, ca, owner, wrong, node_id: rows)


@pytest.mark.parametrize("client_line, forged_status, passed", [("[code: 2004] Failed to activate SuperNode.", 401, True),
                                                               ("SuperNode ID: 22", 401, False),
                                                               ("[code: 2004] Failed to activate SuperNode.", 200, False)])
def test_wrong_key_passes_only_when_every_attempt_is_refused(panel, monkeypatch, client_line, forged_status, passed):
    controller, _ = panel
    prepare_wrong_key(controller, monkeypatch, client_line, forged_status)
    controller.test_wrong_key()
    assert controller.tests["wrong_key"]["passed"] is passed
    assert controller.stack.env["INTRUDER_KEY"] == "keys/wrong/node_2" and controller.stack.env["INTRUDER_PARTITION"] == "2"


def test_revocation_keeps_the_results_and_starts_a_clean_deployment(panel, monkeypatch):
    controller, _ = panel
    controller.tests["certificate"] = {"passed": True}
    seen = SimpleNamespace(passed=True, exit_code=0, refusal="[code: 2004]", reregister_refusal="[code: 23]")
    deployed = []
    monkeypatch.setattr(controller_module, "revoke", lambda stack, client_id: seen)
    monkeypatch.setattr(controller, "_deploy", lambda: deployed.append(controller.nodes[4]))
    controller.test_revoked()
    assert controller.tests["revoked"]["passed"] and controller.tests["certificate"]["passed"]
    assert deployed == ["revoked"]

    def broken(stack, client_id):
        raise RuntimeError("docker is not running")

    monkeypatch.setattr(controller_module, "revoke", broken)
    with pytest.raises(RuntimeError):
        controller.test_revoked()
    assert len(deployed) == 2


def test_every_check_of_the_page_exists_on_the_server(panel):
    controller, client = panel
    script = client.get("/static/panel.js").text
    keys = [line.split(":")[0].strip() for line in script.split("const TESTS = {")[1].split("\n};")[0].splitlines() if line.strip()]
    assert keys == ["certificate", "unregistered", "self_register", "wrong_key", "rogue_server", "revoked"]
    for key in keys:
        assert client.post(f"/api/test/{key}", headers=HEADERS).status_code == 409  # known, but the system is off
    assert client.post("/api/test/unknown", headers=HEADERS).status_code == 404
