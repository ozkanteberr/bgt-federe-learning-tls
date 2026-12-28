import numpy as np
import pytest
from flwr.app import Array, ArrayRecord, MetricRecord, RecordDict

from fedids.fl.strategies import build_strategy, clip_update, update_norm

GLOBAL = {"w": np.zeros(2, dtype=np.float32), "b": np.zeros(1, dtype=np.float32)}


class FakeReply:
    def __init__(self, w: list[float], b: float, partition_id: int, num_examples: int = 10) -> None:
        arrays = ArrayRecord({"w": Array(np.array(w, dtype=np.float32)), "b": Array(np.array([b], dtype=np.float32))})
        metrics = MetricRecord({"num-examples": num_examples, "partition-id": partition_id})
        self.content = RecordDict({"arrays": arrays, "metrics": metrics})

    def has_error(self) -> bool:
        return False


def honest_and_malicious_replies() -> list[FakeReply]:
    return [FakeReply([0.1, 0.1], 0.0, 1), FakeReply([0.2, 0.1], 0.0, 2),
            FakeReply([0.1, 0.2], 0.0, 3), FakeReply([30.0, 40.0], 0.0, 4)]


def aggregate(aggregation: str, replies: list[FakeReply], clip_norm: float = 1.0):
    strategy = build_strategy(aggregation, clip_norm, num_clients=len(replies))
    strategy.global_weights = GLOBAL
    arrays, _ = strategy.aggregate_train(1, replies)
    return {k: v.numpy() for k, v in arrays.items()}, strategy


def test_update_norm_is_l2_over_all_layers():
    local = {"w": np.array([3.0, 0.0]), "b": np.array([4.0])}
    assert update_norm(local, GLOBAL) == pytest.approx(5.0)


def test_clip_update_scales_large_updates_and_keeps_small_ones():
    large = {"w": np.array([3.0, 0.0]), "b": np.array([4.0])}
    clipped = clip_update(large, GLOBAL, max_norm=1.0)
    assert update_norm(clipped, GLOBAL) == pytest.approx(1.0)
    np.testing.assert_allclose(clipped["w"], [0.6, 0.0])
    small = {"w": np.array([0.3, 0.0]), "b": np.array([0.4])}
    np.testing.assert_allclose(clip_update(small, GLOBAL, max_norm=1.0)["b"], [0.4])


def test_fedavg_is_weighted_by_num_examples():
    replies = [FakeReply([1.0, 1.0], 0.0, 1, num_examples=30), FakeReply([5.0, 5.0], 0.0, 2, num_examples=10)]
    arrays, _ = aggregate("fedavg", replies)
    np.testing.assert_allclose(arrays["w"], [2.0, 2.0])


def test_median_ignores_a_single_outlier_client():
    arrays, _ = aggregate("median", honest_and_malicious_replies())
    np.testing.assert_allclose(arrays["w"], [0.15, 0.15], rtol=1e-6)


def test_clipping_bounds_the_outlier_influence():
    fedavg, _ = aggregate("fedavg", honest_and_malicious_replies())
    clipped, strategy = aggregate("clip", honest_and_malicious_replies(), clip_norm=1.0)
    assert update_norm(clipped, GLOBAL) < 0.5 < update_norm(fedavg, GLOBAL)
    outlier = next(r for r in strategy.norm_log if r["partition_id"] == 4)
    assert outlier["update_norm"] == pytest.approx(50.0)


@pytest.mark.parametrize("aggregation", ["fedavg", "median", "clip"])
@pytest.mark.parametrize("bad", [float("nan"), float("inf")])
def test_update_with_nan_or_infinity_is_left_out(aggregation, bad):
    honest = honest_and_malicious_replies()[:3]
    expected, _ = aggregate(aggregation, honest_and_malicious_replies()[:3], clip_norm=0.0)
    arrays, strategy = aggregate(aggregation, honest + [FakeReply([bad, 0.0], 0.0, 4)], clip_norm=0.0)
    np.testing.assert_allclose(arrays["w"], expected["w"])
    assert [r["partition_id"] for r in strategy.norm_log] == [1, 2, 3]


@pytest.mark.parametrize("aggregation", ["fedavg", "median", "clip"])
def test_round_without_a_usable_update_keeps_the_global_model(aggregation):
    strategy = build_strategy(aggregation, 0.0, num_clients=1)
    strategy.global_weights = GLOBAL
    assert strategy.aggregate_train(1, [FakeReply([float("nan"), 0.0], 0.0, 1)]) == (None, None)


def test_norm_log_records_every_client():
    _, strategy = aggregate("median", honest_and_malicious_replies())
    assert sorted(r["partition_id"] for r in strategy.norm_log) == [1, 2, 3, 4]


def test_unknown_aggregation_is_rejected():
    with pytest.raises(ValueError):
        build_strategy("krum", 1.0, num_clients=4)


def test_adaptive_clipping_caps_updates_at_the_round_median_norm():
    _, strategy = aggregate("clip", honest_and_malicious_replies(), clip_norm=0.0)
    norms = sorted(r["update_norm"] for r in strategy.norm_log)
    assert strategy.clip_log == [{"round": 1, "threshold": pytest.approx((norms[1] + norms[2]) / 2), "clipped": 1}]


@pytest.mark.parametrize("aggregation", ["fedavg", "median", "clip"])
@pytest.mark.parametrize("reported", [10_000_000, -29, 0, 9])
def test_update_with_a_false_example_count_is_left_out(aggregation, reported):
    strategy = build_strategy(aggregation, 0.0, num_clients=4, agreed_examples={1: 10, 2: 10, 3: 10, 4: 10})
    strategy.global_weights = GLOBAL
    honest = [FakeReply([1.0, 1.0], 0.0, client) for client in (1, 2, 3)]
    arrays, _ = strategy.aggregate_train(1, honest + [FakeReply([-1.0, -1.0], 0.0, 4, num_examples=reported)])
    np.testing.assert_allclose(arrays["w"].numpy(), [1.0, 1.0])
    assert [r["partition_id"] for r in strategy.norm_log] == [1, 2, 3]


def test_true_example_counts_are_accepted_even_when_clients_differ():
    strategy = build_strategy("fedavg", 0.0, num_clients=2, agreed_examples={1: 30, 2: 10})
    strategy.global_weights = GLOBAL
    arrays, _ = strategy.aggregate_train(1, [FakeReply([1.0, 1.0], 0.0, 1, 30), FakeReply([5.0, 5.0], 0.0, 2, 10)])
    np.testing.assert_allclose(arrays["w"].numpy(), [2.0, 2.0])
