import numpy as np
import pandas as pd
import pytest
import torch

from fedids.evaluate_csv import UnusableCsv, load_external, score
from fedids.model import build_mlp


@pytest.fixture
def test_table(synthetic_package) -> pd.DataFrame:
    return pd.read_csv(synthetic_package.split_path("test"))


@pytest.fixture
def model_path(synthetic_package, tmp_path):
    torch.manual_seed(0)
    path = tmp_path / "model.pt"
    torch.save(build_mlp(synthetic_package.input_dim, [8, 4]).state_dict(), path)
    return path


def as_csv(table: pd.DataFrame, **options) -> bytes:
    return table.to_csv(index=False, **options).encode("utf-8")


def test_external_file_is_scaled_exactly_like_the_package(synthetic_package):
    expected = synthetic_package.load("test")
    data = load_external(synthetic_package.split_path("test").read_bytes(), synthetic_package)
    np.testing.assert_array_equal(data.X, expected.X)
    np.testing.assert_array_equal(data.y, expected.y)


def test_column_order_case_and_extra_columns_do_not_matter(synthetic_package, test_table):
    changed = test_table[test_table.columns[::-1]].rename(columns={"f_a": "F A", "target": "Target"}).assign(extra="x")
    np.testing.assert_array_equal(load_external(as_csv(changed), synthetic_package).X, synthetic_package.load("test").X)


def test_semicolon_file_with_decimal_commas(synthetic_package, test_table):
    data = load_external(as_csv(test_table, sep=";", decimal=","), synthetic_package)
    np.testing.assert_allclose(data.X, synthetic_package.load("test").X, rtol=1e-6)


def test_rows_without_usable_numbers_are_dropped_and_counted(synthetic_package, test_table):
    table = test_table.copy()
    table.loc[0, "f_a"], table.loc[1, "f_b"] = np.inf, np.nan
    data = load_external(as_csv(table), synthetic_package)
    assert (data.dropped, len(data.X), len(data.y)) == (2, len(table) - 2, len(table) - 2)


def test_text_labels_become_normal_and_attack(synthetic_package, test_table, model_path):
    table = test_table.assign(target=["BENIGN"] * 5 + ["DDOS-ICMP_FLOOD"] * 5)
    result = score(as_csv(table), model_path, synthetic_package)
    assert result["metrics"]["tn"] + result["metrics"]["fp"] == 5
    assert {row["type"]: row["attack"] for row in result["by_type"]} == {"BENIGN": False, "DDOS-ICMP_FLOOD": True}


def test_unlabelled_file_gives_predictions_only(synthetic_package, test_table, model_path, tmp_path):
    out = tmp_path / "out" / "predictions.csv"
    result = score(as_csv(test_table.drop(columns="target")), model_path, synthetic_package, out)
    written = pd.read_csv(out)
    assert result["metrics"] is None and result["predicted_attack"] == written["predicted"].sum()
    assert ((written["attack_probability"] >= 0.5) == (written["predicted"] == 1)).all()


@pytest.mark.parametrize(("change", "reason"), [
    (lambda t: t.drop(columns="f_b"), "missing_columns"),
    (lambda t: t.assign(target=range(len(t))), "bad_labels"),
    (lambda t: t.assign(target=[None] + [1] * (len(t) - 1)), "empty_labels"),
    (lambda t: t.assign(f_a="abc"), "no_rows"),
])
def test_unusable_files_say_why(synthetic_package, test_table, change, reason):
    with pytest.raises(UnusableCsv) as error:
        load_external(as_csv(change(test_table)), synthetic_package)
    assert error.value.reason == reason


def test_empty_file_is_refused(synthetic_package):
    with pytest.raises(UnusableCsv):
        load_external(b"", synthetic_package)
