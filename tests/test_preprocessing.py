"""The preprocessor behaves the same at training and prediction time."""

import numpy as np

from src.data.preprocess import build_preprocessor, input_columns, readable_name, source_feature
from tests.conftest import random_model_frame


def test_same_rows_give_same_matrix_after_fitting(config):
    frame = random_model_frame(config)
    preprocessor = build_preprocessor(config).fit(frame[input_columns(config)])
    full = preprocessor.transform(frame[input_columns(config)])
    one_by_one = np.vstack([preprocessor.transform(frame[input_columns(config)].iloc[[i]]) for i in range(5)])
    np.testing.assert_allclose(full[:5], one_by_one)


def test_missing_values_and_unseen_categories(config):
    frame = random_model_frame(config)
    frame.loc[frame.index[:10], "cvss3_base"] = np.nan  # some training rows have no CVSS v3 score
    preprocessor = build_preprocessor(config).fit(frame[input_columns(config)])
    names = list(preprocessor.get_feature_names_out())
    assert "num__missingindicator_cvss3_base" in names  # a "was missing" column is learned from training data

    new = frame.iloc[10:13].copy()
    new.loc[new.index[0], "cvss3_base"] = np.nan
    new.loc[new.index[1], "vendor"] = "never-seen-before"
    matrix = preprocessor.transform(new[input_columns(config)])
    assert np.isfinite(matrix).all()
    indicator = names.index("num__missingindicator_cvss3_base")
    assert matrix[0, indicator] > matrix[2, indicator]  # (the indicator is standardised with the other numbers)
    vendor_columns = [i for i, n in enumerate(names) if n.startswith("cat__vendor_")]
    assert matrix[1, vendor_columns].sum() == 0  # an unseen vendor does not switch on a known vendor column


def test_fit_uses_training_rows_only(config):
    train = random_model_frame(config, seed=1)
    other = random_model_frame(config, seed=2)
    other["cvss3_base"] = other["cvss3_base"] + 100  # very different distribution
    preprocessor = build_preprocessor(config).fit(train[input_columns(config)])
    scaler = preprocessor.named_transformers_["num"].named_steps["scale"]
    position = list(preprocessor.named_transformers_["num"].feature_names_in_).index("cvss3_base")
    assert abs(scaler.mean_[position] - train["cvss3_base"].mean()) < 1e-9


def test_excluding_a_feature_group(config):
    removed = ["epss_score", "epss_percentile", "epss_change_30d"]
    columns = input_columns(config, removed)
    assert not set(removed) & set(columns)
    frame = random_model_frame(config)
    names = build_preprocessor(config, removed).fit(frame[columns]).get_feature_names_out()
    assert not any("epss" in n for n in names)


def test_readable_names():
    assert readable_name("cat__vendor_microsoft") == "vendor = microsoft"
    assert readable_name("cat__cvss3_source_nvd") == "cvss3_source = nvd"
    assert readable_name("num__missingindicator_cvss3_base") == "cvss3_base is missing"
    assert source_feature("cat__attack_vector_network") == "attack_vector"
    assert source_feature("cnt__kev_vendor_prior_count") == "kev_vendor_prior_count"
