import numpy as np
import pytest

from fedids.data.poison import flip_attack_labels

LABELS = np.array([0] * 50 + [1] * 50, dtype=np.float32)


@pytest.mark.parametrize("rate, expected", [(0.0, 0), (0.3, 15), (0.6, 30), (1.0, 50)])
def test_flips_requested_share_of_attack_labels(rate, expected):
    poisoned, flipped = flip_attack_labels(LABELS, rate, positive_class=1, seed=42)
    assert len(flipped) == expected
    assert int(poisoned.sum()) == 50 - expected
    assert np.all(LABELS[flipped] == 1) and np.all(poisoned[flipped] == 0)


def test_normal_labels_and_input_stay_untouched():
    original = LABELS.copy()
    poisoned, _ = flip_attack_labels(LABELS, 0.6, positive_class=1, seed=42)
    assert np.array_equal(LABELS, original)
    assert np.array_equal(poisoned[:50], original[:50])


def test_flipped_selection_is_reproducible():
    _, first = flip_attack_labels(LABELS, 0.3, positive_class=1, seed=42)
    _, again = flip_attack_labels(LABELS, 0.3, positive_class=1, seed=42)
    _, other = flip_attack_labels(LABELS, 0.3, positive_class=1, seed=43)
    assert np.array_equal(first, again) and not np.array_equal(first, other)


def test_rejects_invalid_rate():
    with pytest.raises(ValueError):
        flip_attack_labels(LABELS, 1.5, positive_class=1, seed=42)
