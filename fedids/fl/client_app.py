from dataclasses import dataclass
from logging import INFO
from pathlib import Path

import numpy as np
import torch
from flwr.app import ArrayRecord, Context, Message, MetricRecord, RecordDict
from flwr.clientapp import ClientApp
from flwr.common.logger import log

from fedids.config import runtime_path
from fedids.data.partition import client_file
from fedids.data.poison import flip_attack_labels
from fedids.model import mlp_from_state_dict
from fedids.training import make_loader, seed_everything, train_epoch

app = ClientApp()


@dataclass(frozen=True)
class LocalData:
    X: np.ndarray
    y: np.ndarray
    flipped: int


def load_local_data(data_dir: Path, seed: int, scheme: str, client_id: int, poison_rate: float) -> LocalData:
    saved = np.load(client_file(data_dir, seed, scheme, client_id))
    y = saved["y"]
    flipped = np.array([], dtype=int)
    if poison_rate > 0:
        y, flipped = flip_attack_labels(y, poison_rate, int(saved["positive_class"]), seed)
    return LocalData(X=saved["X"], y=y, flipped=len(flipped))


def loader_seed(seed: int, client_id: int, server_round: int) -> int:
    return seed * 10_000 + client_id * 100 + server_round


@app.train()
def train(msg: Message, context: Context) -> Message:
    run, node = context.run_config, context.node_config
    config = msg.content["config"]
    seed, client_id, server_round = int(run["seed"]), int(node["partition-id"]), int(config["server-round"])
    poison_rate = float(node.get("poison-rate", 0.0))

    data = load_local_data(runtime_path(str(node["data-dir"])), seed, str(run["partition-scheme"]), client_id, poison_rate)
    if data.flipped:
        log(INFO, "client %d: %d attack labels flipped to normal (rate %.2f)", client_id, data.flipped, poison_rate)

    seed_everything(seed)
    model = mlp_from_state_dict(msg.content["arrays"].to_torch_state_dict())
    optimizer = torch.optim.Adam(model.parameters(), lr=float(config["learning-rate"]))
    loader = make_loader(data.X, data.y, int(config["batch-size"]), loader_seed(seed, client_id, server_round))
    for _ in range(int(config["local-epochs"])):
        train_loss = train_epoch(model, loader, optimizer)

    metrics = MetricRecord({"train-loss": train_loss, "num-examples": len(data.y), "partition-id": client_id})
    content = RecordDict({"arrays": ArrayRecord(model.state_dict()), "metrics": metrics})
    return Message(content=content, reply_to=msg)
