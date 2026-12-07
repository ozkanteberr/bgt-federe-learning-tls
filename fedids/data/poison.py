import numpy as np


def flip_attack_labels(y: np.ndarray, rate: float, positive_class: int, seed: int) -> tuple[np.ndarray, np.ndarray]:
    if not 0.0 <= rate <= 1.0:
        raise ValueError(f"Flip rate must be in [0, 1], got {rate}")
    attack = np.flatnonzero(y == positive_class)
    count = int(round(rate * len(attack)))
    flipped = np.sort(np.random.default_rng(seed).choice(attack, size=count, replace=False))
    poisoned = y.copy()
    poisoned[flipped] = 1 - positive_class
    return poisoned, flipped
