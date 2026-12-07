import tomllib
from types import SimpleNamespace

from fedids.runner import Run, experiment_plan, run_config_string


def fake_package(rates: list[float]) -> SimpleNamespace:
    return SimpleNamespace(config={"poisoning": {"flip_rates": rates, "malicious_client_id": 1}})


def test_plan_follows_the_flip_rates_in_the_shared_config():
    plan = experiment_plan(fake_package([0.25, 0.5]))
    assert [run.name for run in plan["E5"]] == ["flip25", "flip50"]
    assert [run.name for run in plan["E6"]] == ["median_clean", "median_flip25", "median_flip50",
                                                "clip_clean", "clip_flip25", "clip_flip50"]
    assert not plan["E2"][0].secure and all(run.secure for name in ("E3", "E4", "E5", "E6") for run in plan[name])


def test_run_config_string_is_valid_toml():
    parsed = tomllib.loads("\n".join(run_config_string(Run("E6", "clip_flip30", aggregation="clip"), 43, 0, "results").split(" ")))
    assert parsed == {"experiment": "E6", "run-name": "clip_flip30", "seed": 43, "num-server-rounds": 0,
                      "partition-scheme": "iid", "aggregation": "clip", "clip-norm": 0.0, "output-dir": "results"}
