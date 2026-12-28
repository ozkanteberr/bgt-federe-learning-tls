import argparse
from types import SimpleNamespace

import fedids.demo as demo_module
from fedids.runner import Run


def test_failed_training_does_not_show_the_scores_of_an_older_run(tmp_path, monkeypatch, capsys):
    old = tmp_path / "results" / "_demo" / "DEMO" / "demo" / "seed_42" / "metrics.json"
    old.parent.mkdir(parents=True)
    old.write_text('{"test": {"accuracy": 1, "precision": 1, "attack_recall": 1, "f1": 1, "fpr": 0}}', encoding="utf-8")
    ticks = iter(range(0, 10_000, 30))
    monkeypatch.setattr(demo_module, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(demo_module, "stage_app", lambda: tmp_path)
    monkeypatch.setattr(demo_module, "subprocess", SimpleNamespace(run=lambda *args, **kwargs: None))
    monkeypatch.setattr(demo_module, "time", SimpleNamespace(monotonic=lambda: next(ticks), sleep=lambda seconds: None))

    demo = demo_module.Demo.__new__(demo_module.Demo)
    demo.args = argparse.Namespace(name="demo", seed=42, rounds=1, local_epochs=0, aggregation="fedavg", poison_rate=0.0, pause=False)
    demo.stack, demo.malicious, demo.step_no = SimpleNamespace(run=Run("DEMO", "demo"), env={}), 1, 0
    demo.train()

    shown = capsys.readouterr().out
    assert "TRAINING FAILED" in shown and "final test" not in shown
