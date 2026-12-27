import numpy as np
import pandas as pd
import pytest

from fedids.config import project_path
from fedids.data.dataset import DataPackage


def test_load_applies_shared_scaler(synthetic_package):
    raw = pd.read_csv(synthetic_package.split_path("train"))
    split = synthetic_package.load("train")
    expected = (raw[["f_a", "f_b", "f_c"]].to_numpy() - 10.0) / 2.0
    np.testing.assert_allclose(split.X, expected, rtol=1e-6)
    assert split.X.dtype == np.float32
    assert synthetic_package.input_dim == 3


def test_load_excludes_non_feature_columns(synthetic_package):
    split = synthetic_package.load("val")
    assert split.X.shape == (10, 3)
    assert split.ids.tolist() == list(range(81, 91))


def test_verify_integrity_detects_tampering(synthetic_package):
    synthetic_package.verify_integrity()
    path = synthetic_package.split_path("test")
    path.write_text(path.read_text() + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="test"):
        synthetic_package.verify_integrity()


def test_verify_integrity_of_server_splits_does_not_need_the_training_file(synthetic_package):
    synthetic_package.split_path("train").unlink()
    synthetic_package.verify_integrity(("val", "test"))
    with pytest.raises(FileNotFoundError):
        synthetic_package.verify_integrity()


@pytest.mark.skipif(not project_path("data_package").exists(), reason="instructor data package not present")
def test_instructor_package_matches_published_counts():
    package = DataPackage.open(project_path("data_package"))
    package.verify_integrity()
    for split, counts in package.config["dataset"]["counts"].items():
        data = package.load(split)
        assert len(data.y) == counts["total"]
        assert int((data.y == package.positive_class).sum()) == counts["attack_1"]
        assert data.X.shape[1] == package.config["preprocessing"]["input_dim"]
