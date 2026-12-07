import numpy as np
import pytest

from fedids.metrics import classification_metrics


def test_metrics_match_hand_computed_confusion_matrix():
    y = np.array([1, 1, 1, 1, 0, 0, 0, 0, 0, 0], dtype=np.float32)
    logits = np.array([2.0, 0.0, 1.5, -1.0, -3.0, -0.1, 0.5, -2.0, -1.0, -4.0])
    m = classification_metrics(y, logits)
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (3, 1, 1, 5)
    assert m["accuracy"] == pytest.approx(0.8)
    assert m["precision"] == pytest.approx(0.75)
    assert m["attack_recall"] == pytest.approx(0.75)
    assert m["f1"] == pytest.approx(0.75)
    assert m["fpr"] == pytest.approx(1 / 6)


def test_zero_logit_is_classified_as_attack():
    m = classification_metrics(np.array([1.0]), np.array([0.0]))
    assert m["tp"] == 1


def test_no_positive_predictions_do_not_divide_by_zero():
    m = classification_metrics(np.array([1.0, 0.0]), np.array([-1.0, -1.0]))
    assert m["precision"] == 0.0 and m["f1"] == 0.0 and m["fpr"] == 0.0
