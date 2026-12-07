from torch import nn


def build_mlp(input_dim: int, hidden: list[int]) -> nn.Sequential:
    layers: list[nn.Module] = []
    width = input_dim
    for size in hidden:
        layers += [nn.Linear(width, size), nn.ReLU()]
        width = size
    layers.append(nn.Linear(width, 1))
    return nn.Sequential(*layers)


def hidden_layers(model_config: dict) -> list[int]:
    return [int(size) for size in model_config["layers"][1:-1]]
