import torch
from torch import nn

from fedids.model import build_mlp, hidden_layers, mlp_from_state_dict


def test_mlp_follows_configured_layer_sizes():
    model = build_mlp(39, hidden_layers({"layers": [39, 64, 32, 1]}))
    linear = [m for m in model if isinstance(m, nn.Linear)]
    assert [(l.in_features, l.out_features) for l in linear] == [(39, 64), (64, 32), (32, 1)]
    assert sum(isinstance(m, nn.ReLU) for m in model) == 2
    assert isinstance(model[-1], nn.Linear)


def test_mlp_can_be_rebuilt_from_received_weights():
    original = build_mlp(39, [64, 32])
    rebuilt = mlp_from_state_dict(original.state_dict())
    x = torch.randn(5, 39)
    assert torch.equal(original(x), rebuilt(x))


def test_mlp_outputs_one_logit_per_record():
    model = build_mlp(5, [4, 3])
    assert model(torch.zeros(7, 5)).shape == (7, 1)
