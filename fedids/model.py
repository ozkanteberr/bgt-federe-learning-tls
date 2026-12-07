from torch import nn


def build_mlp(input_dim: int, hidden: list[int]) -> nn.Sequential:
    layers: list[nn.Module] = []
    width = input_dim
    for size in hidden:
        layers += [nn.Linear(width, size), nn.ReLU()]
        width = size
    layers.append(nn.Linear(width, 1))
    return nn.Sequential(*layers)


def mlp_from_state_dict(state_dict: dict) -> nn.Sequential:
    weights = [tensor for name, tensor in state_dict.items() if name.endswith("weight")]
    model = build_mlp(weights[0].shape[1], [w.shape[0] for w in weights[:-1]])
    model.load_state_dict(state_dict)
    return model


def hidden_layers(model_config: dict) -> list[int]:
    return [int(size) for size in model_config["layers"][1:-1]]
