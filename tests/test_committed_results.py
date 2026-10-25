"""The results that come with the repository (artifacts/) load and work on this system:
the saved models unpickle and predict, and the saved results are consistent.
Skipped in a copy of the project that has no saved results."""

import numpy as np
import pandas as pd
import pytest

from src.config import load_config, project_path
from src.models.train_classifier import predict_probability
from src.models.train_regressor import IMPACT_MAX, predict_impact
from src.services import launcher
from src.services.artifacts import artifact_dir, load_json, load_model

CONFIG = load_config()
HAS_RESULTS = all(path.exists() for path in launcher.results_bundle(CONFIG))
pytestmark = pytest.mark.skipif(not HAS_RESULTS, reason="saved results not present (run the pipeline)")


def test_saved_likelihood_models_load_and_predict():
    frame = launcher.check_feature_frame(CONFIG)
    for name in ("selected_calibrated", "logistic_regression", "random_forest", "xgboost"):
        probabilities = predict_probability(load_model(CONFIG, name), frame, CONFIG)
        assert len(probabilities) == len(frame), name
        assert np.isfinite(probabilities).all() and ((probabilities >= 0) & (probabilities <= 1)).all(), name


def test_saved_impact_regressor_loads_and_predicts():
    texts = pd.DataFrame({"description": ["Remote code execution via a crafted request.", "Minor information leak."],
                          "source_identifier": ["unknown", "unknown"]})
    estimates = predict_impact(load_model(CONFIG, "impact_regressor"), texts)
    assert np.isfinite(estimates).all() and ((estimates >= 0) & (estimates <= IMPACT_MAX)).all()


def test_saved_models_hold_no_compiler_specific_xgboost_state():
    # XGBoost's own pickle format embeds the text form of a C++ random-generator state, which
    # differs between compilers: such a model saved on Linux cannot be loaded on Windows.
    for path in sorted(artifact_dir(CONFIG, "models").glob("*.joblib")):
        assert b"rng_state" not in path.read_bytes(), path.name


def test_saved_results_are_consistent():
    evaluation = load_json(artifact_dir(CONFIG, "evaluation") / "evaluation_summary.json")
    metrics = {row["method"]: row for row in evaluation["metrics"]}
    assert evaluation["test_positives"] > 0 and evaluation["test_rows"] > evaluation["test_positives"]
    assert 0 < metrics["selected_calibrated"]["pr_auc"] <= 1
    snapshot = load_json(artifact_dir(CONFIG) / "data_snapshot.json")
    assert snapshot["snapshot_date"] == load_json(artifact_dir(CONFIG) / "run_manifest.json")["data_snapshot_date"]
    summary = load_json(artifact_dir(CONFIG, "risk") / "scoring_summary.json")
    for name in CONFIG["risk_scoring"]["scoring_dates"]:
        assets = pd.read_parquet(artifact_dir(CONFIG, "risk") / f"{name}_assets.parquet")
        assert len(assets) == summary["dates"][name]["assets_scored"]
        assert assets["risk_score"].between(0, 100).all()
    assert load_json(project_path(CONFIG, "processed") / "dataset_summary.json")["horizon_days"] == \
        CONFIG["study"]["horizon_days"]
