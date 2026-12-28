from collections.abc import Iterable
from logging import INFO, WARNING

import numpy as np
from flwr.app import Array, ArrayRecord, ConfigRecord, Message, MetricRecord
from flwr.common.logger import log
from flwr.serverapp import Grid
from flwr.serverapp.strategy import FedAvg, FedMedian

Weights = dict[str, np.ndarray]


def to_numpy(arrays: ArrayRecord) -> Weights:
    return {key: array.numpy() for key, array in arrays.items()}


def update_norm(local: Weights, global_weights: Weights) -> float:
    return float(np.sqrt(sum(np.sum((local[k] - global_weights[k]) ** 2) for k in global_weights)))


def clip_update(local: Weights, global_weights: Weights, max_norm: float) -> Weights:
    norm = update_norm(local, global_weights)
    factor = min(1.0, max_norm / norm) if norm > 0 else 1.0
    return {k: global_weights[k] + factor * (local[k] - global_weights[k]) for k in global_weights}


def is_finite(msg: Message) -> bool:
    values = [*to_numpy(msg.content["arrays"]).values(), float(msg.content["metrics"]["num-examples"])]
    return all(bool(np.isfinite(value).all()) for value in values)


class UpdateNormTracking:
    """Drops client updates with NaN or infinite values and records the L2 norm of the others before aggregation."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.global_weights: Weights = {}
        self.norm_log: list[dict] = []

    def configure_train(self, server_round: int, arrays: ArrayRecord, config: ConfigRecord, grid: Grid) -> Iterable[Message]:
        self.global_weights = to_numpy(arrays)
        return super().configure_train(server_round, arrays, config, grid)

    def usable(self, server_round: int, replies: Iterable[Message]) -> list[Message]:
        """One NaN is enough to turn the mean, the clipped mean and the median into NaN, so such an update is left out."""
        kept = []
        for msg in replies:
            if msg.has_error() or is_finite(msg):
                kept.append(msg)
            else:
                log(WARNING, "round %d: update of client %d ignored, it holds NaN or infinite values",
                    server_round, int(msg.content["metrics"]["partition-id"]))
        return kept

    def record_norms(self, server_round: int, replies: list[Message]) -> None:
        for msg in replies:
            if msg.has_error():
                continue
            metrics = msg.content["metrics"]
            norm = update_norm(to_numpy(msg.content["arrays"]), self.global_weights)
            self.norm_log.append({"round": server_round, "partition_id": int(metrics["partition-id"]),
                                  "num_examples": int(metrics["num-examples"]), "update_norm": norm})

    def aggregate_train(self, server_round: int, replies: Iterable[Message]) -> tuple[ArrayRecord | None, MetricRecord | None]:
        replies = self.usable(server_round, replies)
        self.record_norms(server_round, replies)
        return super().aggregate_train(server_round, replies)


class TrackedFedAvg(UpdateNormTracking, FedAvg):
    pass


class TrackedFedMedian(UpdateNormTracking, FedMedian):
    pass


class NormClippedFedAvg(UpdateNormTracking, FedAvg):
    """FedAvg over client updates whose L2 norm is capped at clip_norm, or at the round's median norm when clip_norm <= 0."""

    def __init__(self, clip_norm: float, **kwargs) -> None:
        super().__init__(**kwargs)
        self.clip_norm = clip_norm
        self.clip_log: list[dict] = []

    def aggregate_train(self, server_round: int, replies: Iterable[Message]) -> tuple[ArrayRecord | None, MetricRecord | None]:
        replies = [msg for msg in self.usable(server_round, replies) if not msg.has_error()]
        if not replies:
            return None, None  # Flower then keeps the global model of the previous round
        self.record_norms(server_round, replies)
        locals_ = [to_numpy(msg.content["arrays"]) for msg in replies]
        norms = [update_norm(local, self.global_weights) for local in locals_]
        threshold = self.clip_norm if self.clip_norm > 0 else float(np.median(norms))
        for msg, local in zip(replies, locals_):
            msg.content["arrays"] = ArrayRecord({k: Array(v) for k, v in clip_update(local, self.global_weights, threshold).items()})
        clipped = int(sum(norm > threshold for norm in norms))
        self.clip_log.append({"round": server_round, "threshold": threshold, "clipped": clipped})
        log(INFO, "aggregate_train: %d update(s) clipped to norm %.3f", clipped, threshold)
        return FedAvg.aggregate_train(self, server_round, replies)


def build_strategy(aggregation: str, clip_norm: float, num_clients: int) -> UpdateNormTracking:
    common = dict(fraction_train=1.0, fraction_evaluate=0.0, min_train_nodes=num_clients,
                  min_available_nodes=num_clients, weighted_by_key="num-examples")
    if aggregation == "fedavg":
        return TrackedFedAvg(**common)
    if aggregation == "median":
        return TrackedFedMedian(**common)
    if aggregation == "clip":
        return NormClippedFedAvg(clip_norm=clip_norm, **common)
    raise ValueError(f"Unknown aggregation: {aggregation}")
