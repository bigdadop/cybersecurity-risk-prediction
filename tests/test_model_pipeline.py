"""Model pipelines: valid outputs, reproducibility and artifact round-trips."""

import copy
import copyreg

import joblib
import numpy as np
import pandas as pd
import xgboost

from src.models.baselines import cvss_ranking_score, epss_ranking_score
from src.models.train_classifier import fit_pipeline, make_pipeline, predict_probability, weighted_metrics
from src.models.train_regressor import IMPACT_MAX, make_impact_pipeline, predict_impact, regression_metrics
from src.services.artifacts import load_json, load_model, save_json, save_model
from tests.conftest import random_model_frame


def test_each_model_type_gives_valid_probabilities(config):
    frame = random_model_frame(config)
    for model_type, params in (("logistic_regression", {"C": 1.0}),
                               ("random_forest", {"min_samples_leaf": 5, "max_depth": 6}),
                               ("xgboost", {"max_depth": 3, "learning_rate": 0.1})):
        settings = copy.deepcopy(config)
        settings["models"]["random_forest"]["n_estimators"] = 20
        settings["models"]["xgboost"]["n_estimators"] = 30
        model = fit_pipeline(make_pipeline(model_type, params, settings), frame, settings)
        p = predict_probability(model, frame, settings)
        assert np.isfinite(p).all() and ((p >= 0) & (p <= 1)).all(), model_type
        # The planted signal (positives have higher EPSS) should be learned.
        assert weighted_metrics(frame["label"], p, frame["sample_weight"])["roc_auc"] > 0.7, model_type


def test_training_is_reproducible(config):
    frame = random_model_frame(config)
    settings = copy.deepcopy(config)
    settings["models"]["xgboost"]["n_estimators"] = 30
    first = predict_probability(fit_pipeline(make_pipeline("xgboost", {"max_depth": 3, "learning_rate": 0.1}, settings),
                                             frame, settings), frame, settings)
    second = predict_probability(fit_pipeline(make_pipeline("xgboost", {"max_depth": 3, "learning_rate": 0.1}, settings),
                                              frame, settings), frame, settings)
    np.testing.assert_array_equal(first, second)


def test_model_artifacts_round_trip(config, tmp_path):
    settings = copy.deepcopy(config)
    settings["paths"]["artifacts"] = str(tmp_path)
    frame = random_model_frame(settings)
    model = fit_pipeline(make_pipeline("logistic_regression", {"C": 1.0}, settings), frame, settings)
    save_model(model, settings, "unit_test_model", {"features": list(frame.columns)})
    loaded = load_model(settings, "unit_test_model")
    np.testing.assert_array_equal(predict_probability(model, frame, settings), predict_probability(loaded, frame, settings))
    assert load_json(tmp_path / "models" / "unit_test_model.json")["features"][0] == "cve_id"
    assert isinstance(joblib.load(tmp_path / "models" / "unit_test_model.joblib"), type(model))


def test_xgboost_models_are_saved_in_a_portable_format(config, tmp_path):
    settings = copy.deepcopy(config)
    settings["paths"]["artifacts"] = str(tmp_path)
    frame = random_model_frame(settings)
    model = fit_pipeline(make_pipeline("xgboost", {"max_depth": 3, "learning_rate": 0.1}, settings), frame, settings)
    path = save_model(model, settings, "unit_test_xgboost")
    # XGBoost's own pickle format stores a compiler-specific random-generator state that
    # Windows cannot read; the saved file must not contain it
    assert b"rng_state" not in path.read_bytes()
    loaded = load_model(settings, "unit_test_xgboost")
    np.testing.assert_array_equal(predict_probability(model, frame, settings), predict_probability(loaded, frame, settings))
    assert xgboost.Booster not in copyreg.dispatch_table  # ordinary pickling is unchanged afterwards


def test_json_artifacts_replace_nan_with_null(tmp_path):
    save_json({"a": float("nan"), "b": np.float64(1.5), "c": [np.int64(2)]}, tmp_path / "x.json")
    assert load_json(tmp_path / "x.json") == {"a": None, "b": 1.5, "c": [2]}
    assert load_json(tmp_path / "missing.json", default={}) == {}


def test_baselines_rank_missing_scores_last():
    frame = pd.DataFrame({"cvss3_base": [9.8, np.nan, np.nan], "cvss2_base": [np.nan, 7.5, np.nan],
                          "epss_score": [0.1, np.nan, 0.9]})
    assert cvss_ranking_score(frame).tolist() == [9.8, 7.5, -1.0]
    assert epss_ranking_score(frame).tolist() == [0.1, -1.0, 0.9]


def test_regression_pipeline_and_metrics():
    frame = pd.DataFrame({"description": ["remote code execution", "information disclosure", "denial of service"] * 20,
                          "source_identifier": ["a", "b", "c"] * 20})
    target = np.array([5.9, 1.4, 3.6] * 20)
    from sklearn.linear_model import Ridge
    pipeline = make_impact_pipeline(Ridge(alpha=0.1), max_features=100)
    pipeline.named_steps["features"].transformers[0][1].set_params(min_df=1)
    pipeline.fit(frame, target)
    predictions = predict_impact(pipeline, frame)
    assert ((predictions >= 0) & (predictions <= IMPACT_MAX)).all()
    metrics = regression_metrics(target, predictions)
    assert metrics["rmse"] < 0.5 and metrics["n"] == 60
    assert regression_metrics([4.0], [4.0]) is None  # no metric without real targets
