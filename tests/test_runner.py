import tomllib
from types import SimpleNamespace

import pytest
import yaml

import fedids.fl.server_app as server_app
import fedids.runner as runner_module
from fedids.config import PROJECT_ROOT, load_config
from fedids.runner import Run, Stack, experiment_plan, package_mounts, run_config_string, stage_app


def fake_package(rates: list[float]) -> SimpleNamespace:
    return SimpleNamespace(config={"poisoning": {"flip_rates": rates, "malicious_client_id": 1}}, client_ids=[1, 2, 3, 4])


def test_plan_follows_the_flip_rates_in_the_shared_config():
    plan = experiment_plan(fake_package([0.25, 0.5]))
    assert [run.name for run in plan["E5"]] == ["flip25", "flip50"]
    assert [run.name for run in plan["E6"]] == ["median_clean", "median_flip25", "median_flip50",
                                                "clip_clean", "clip_flip25", "clip_flip50"]
    assert not plan["E2"][0].secure and all(run.secure for name in ("E3", "E4", "E5", "E6") for run in plan[name])


def test_run_config_string_is_valid_toml():
    parsed = tomllib.loads("\n".join(run_config_string(Run("E6", "clip_flip30", aggregation="clip"), 43, 0, "results").split(" ")))
    assert parsed == {"experiment": "E6", "run-name": "clip_flip30", "seed": 43, "num-server-rounds": 0, "local-epochs": 0,
                      "partition-scheme": "iid", "aggregation": "clip", "clip-norm": 0.0, "output-dir": "results"}


def test_extra_boosting_runs_use_the_strongest_flip_rate_and_the_client_count_as_scale():
    plan = experiment_plan(fake_package([0.3, 0.6, 1.0]))
    assert [run.name for run in plan["E7"]] == ["fedavg_flip100_x4", "median_flip100_x4", "clip_flip100_x4"]
    assert all(run.poison_rate == 1.0 and run.attack_scale == 4.0 and run.secure for run in plan["E7"])
    assert all(run.attack_scale == 1.0 for name in ("E2", "E3", "E4", "E5", "E6") for run in plan[name])


def test_staged_app_holds_the_code_but_no_data_or_keys(tmp_path):
    staged = stage_app(tmp_path / "app")
    assert {p.name for p in staged.iterdir()} == {"pyproject.toml", "fedids", "config"}
    assert (staged / "fedids" / "fl" / "server_app.py").is_file()
    assert not list(staged.rglob("*.csv")) and not list(staged.rglob("*.key")) and not list(staged.rglob("*.pem"))


def test_superlink_log_returns_only_the_lines_after_the_mark_in_time_order(monkeypatch):
    streams = SimpleNamespace(stdout="T1 start\nT3 request 200\n", stderr="T2 old refusal\n")
    stack = Stack(Run("DEMO", "x"), [1, 2, 3, 4], 1, print)
    monkeypatch.setattr(stack, "sh", lambda args, check=True: streams)
    mark = stack.superlink_mark()
    streams.stdout += "T5 activate-node 412\n"
    streams.stderr += "T4 new refusal\n"
    assert stack.superlink_log(mark).splitlines() == ["T4 new refusal", "T5 activate-node 412"]
    assert len(stack.superlink_log().splitlines()) == 5


def test_compose_mounts_the_configured_package(synthetic_package, monkeypatch):
    monkeypatch.setattr(runner_module, "PROJECT_ROOT", synthetic_package.root.parent)
    assert package_mounts(synthetic_package.root) == {
        "DATA_PACKAGE": synthetic_package.root.name, "VAL_FILE": "data/val.csv", "TEST_FILE": "data/test.csv"}
    with pytest.raises(SystemExit, match="inside the project folder"):
        package_mounts(synthetic_package.root.parent.parent / "elsewhere")


def test_server_app_and_compose_follow_common_yaml(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    default = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["flwr"]["app"]["config"]
    assert server_app.package_directory(default) == tmp_path / load_config()["data_package"]
    monkeypatch.setattr(server_app, "load_config", lambda: {"data_package": "data/raw/other"})
    assert server_app.package_directory(default) == tmp_path / "data/raw/other"
    volumes = yaml.safe_load((PROJECT_ROOT / "docker" / "compose.yml").read_text(encoding="utf-8"))["services"]["superlink"]["volumes"]
    package_volumes = [v for v in volumes if "data/raw" in v]
    assert len(package_volumes) == 3 and all(v.count("${DATA_PACKAGE:-") == 2 for v in package_volumes)
