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


def rejection_reason(msg: Message, agreed_examples: dict[int, int] | None) -> str | None:
    """Why a client update must not be aggregated, or None. The example count is the client's weight in the average."""
    if not all(bool(np.isfinite(value).all()) for value in to_numpy(msg.content["arrays"]).values()):
        return "it holds NaN or infinite values"
    count, client = float(msg.content["metrics"]["num-examples"]), int(msg.content["metrics"]["partition-id"])
    if not (np.isfinite(count) and count > 0):
        return f"it reports {count:g} training examples"
    if agreed_examples is not None and count != agreed_examples.get(client):
        return f"it reports {count:g} training examples, the shared partition table says {agreed_examples.get(client)}"
    return None


class UpdateNormTracking:
    """Drops unusable client updates and records the L2 norm of the others before aggregation.

    With `agreed_examples` (client id -> training records) an update must also report exactly that number of records.
    """

    def __init__(self, *args, agreed_examples: dict[int, int] | None = None, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.agreed_examples = agreed_examples
        self.global_weights: Weights = {}
        self.norm_log: list[dict] = []

    def configure_train(self, server_round: int, arrays: ArrayRecord, config: ConfigRecord, grid: Grid) -> Iterable[Message]:
        self.global_weights = to_numpy(arrays)
        return super().configure_train(server_round, arrays, config, grid)

    def usable(self, server_round: int, replies: Iterable[Message]) -> list[Message]:
        """One NaN spoils the mean, the clipped mean and the median; a false example count buys weight in both means."""
        kept = []
        for msg in replies:
            reason = None if msg.has_error() else rejection_reason(msg, self.agreed_examples)
            if reason is None:
                kept.append(msg)
            else:
                log(WARNING, "round %d: update of client %d ignored, %s", server_round, int(msg.content["metrics"]["partition-id"]), reason)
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


def build_strategy(aggregation: str, clip_norm: float, num_clients: int, agreed_examples: dict[int, int] | None = None) -> UpdateNormTracking:
    common = dict(fraction_train=1.0, fraction_evaluate=0.0, min_train_nodes=num_clients,
                  min_available_nodes=num_clients, weighted_by_key="num-examples", agreed_examples=agreed_examples)
    if aggregation == "fedavg":
        return TrackedFedAvg(**common)
    if aggregation == "median":
        return TrackedFedMedian(**common)
    if aggregation == "clip":
        return NormClippedFedAvg(clip_norm=clip_norm, **common)
    raise ValueError(f"Unknown aggregation: {aggregation}")
