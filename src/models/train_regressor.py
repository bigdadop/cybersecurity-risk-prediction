"""Severity / impact estimation (regression).

Why it is needed: the risk score multiplies likelihood by impact. Impact uses the
CVSS v3.x IMPACT sub-score (0-6, how badly confidentiality, integrity and availability
are affected). Many CVEs have no CVSS v3.x score on the scoring date (old CVEs scored
only with v2, CVEs waiting in NVD's backlog), so for those we ESTIMATE it.

  Target   : the CVSS v3.x impact sub-score that NVD assigned (an observed label)
  Inputs   : the description text (TF-IDF words and word pairs) and the CNA,
             both known when the CVE is published
  Split    : by publication date - train 2016-2023, validation 2024, test 2025-2026
  Models   : baselines (training mean, mean per CNA), Ridge regression, XGBoost
  Metrics  : RMSE (penalises large errors), MAE (average error in score points), R^2

This estimates TECHNICAL impact on the vulnerable component. It is not the business
impact of a real incident; no public dataset records that at asset level.

Run:  python -m src.models.train_regressor
"""

import time

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import Ridge
from sklearn.metrics import mean_absolute_error, mean_squared_error, r2_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from xgboost import XGBRegressor

from src.config import load_config
from src.data.ingest import load_interim_tables
from src.services.artifacts import artifact_dir, save_json, save_model
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)
IMPACT_MAX = 6.0  # largest possible CVSS v3.x impact sub-score (scope changed: 6.0)


def make_impact_pipeline(model, max_features):
    """Text + CNA -> estimated CVSS v3.x impact sub-score.

    TF-IDF turns the description into word / word-pair weights; the CNA is one-hot
    encoded. Both are fitted on the training split only, inside the pipeline."""
    features = ColumnTransformer([
        ("text", TfidfVectorizer(max_features=max_features, ngram_range=(1, 2), min_df=3,
                                 sublinear_tf=True, stop_words="english"), "description"),
        ("cna", OneHotEncoder(handle_unknown="infrequent_if_exist", max_categories=60), ["source_identifier"]),
    ])
    return Pipeline([("features", features), ("model", model)])


def regression_inputs(frame):
    return pd.DataFrame({"description": frame["description"].fillna(""),
                         "source_identifier": frame["source_identifier"].fillna("unknown")})


def predict_impact(pipeline, frame):
    """Estimated impact sub-score, clipped to the valid range 0-6."""
    return np.clip(pipeline.predict(regression_inputs(frame)), 0.0, IMPACT_MAX)


def regression_metrics(actual, predicted):
    actual, predicted = np.asarray(actual, dtype=float), np.asarray(predicted, dtype=float)
    if actual.size < 2:
        return None  # a regression metric needs real targets; never invent them
    return {"rmse": float(np.sqrt(mean_squared_error(actual, predicted))),
            "mae": float(mean_absolute_error(actual, predicted)),
            "r2": float(r2_score(actual, predicted)), "n": int(actual.size)}


def regression_splits(cves, config):
    """CVEs with an NVD impact sub-score, split by publication date."""
    target = config["regression"]["target"]
    scored = cves[cves[target].notna()].copy()
    splits = {}
    for name, period in config["regression"]["splits"].items():
        mask = scored["published"].between(pd.Timestamp(period["first"]), pd.Timestamp(period["last"]))
        splits[name] = scored[mask].reset_index(drop=True)
    return splits


def cna_mean_predictor(train, target):
    """Baseline: the average training impact of the CNA (or the overall average)."""
    overall = float(train[target].mean())
    means = train.groupby("source_identifier")[target].mean()
    return lambda frame: frame["source_identifier"].map(means).fillna(overall).to_numpy()


def run_regression(config):
    settings = config["regression"]
    target = settings["target"]
    seed = config["project"]["random_seed"]
    cves = load_interim_tables(config)["cves"]
    splits = regression_splits(cves, config)
    for name, frame in splits.items():
        log.info("Regression %-10s %6d CVEs with an NVD impact sub-score", name, len(frame))
    if min(len(f) for f in splits.values()) < 50:
        raise ValueError("Too few CVEs with an NVD impact sub-score in one of the regression splits; "
                         "the regression cannot be evaluated honestly with this data.")
    train, validation, test = splits["train"], splits["validation"], splits["test"]

    results = {"target": target, "target_range": [0, IMPACT_MAX],
               "splits": {name: {"rows": len(frame), "first": settings["splits"][name]["first"],
                                 "last": settings["splits"][name]["last"],
                                 "target_mean": float(frame[target].mean())} for name, frame in splits.items()},
               "models": {}}

    # Baselines.
    overall = float(train[target].mean())
    baselines = {"mean_baseline": lambda frame: np.full(len(frame), overall),
                 "cna_mean_baseline": cna_mean_predictor(train, target)}
    for name, predict in baselines.items():
        results["models"][name] = {"validation": regression_metrics(validation[target], predict(validation)),
                                   "test": regression_metrics(test[target], predict(test))}

    # Ridge: choose the regularisation strength on the validation split.
    candidates = []
    for alpha in settings["ridge_alpha_grid"]:
        started = time.time()
        estimator = make_impact_pipeline(Ridge(alpha=alpha), settings["tfidf_max_features"])
        estimator.fit(regression_inputs(train), train[target])
        metrics = regression_metrics(validation[target], predict_impact(estimator, validation))
        candidates.append(("ridge", {"alpha": alpha}, estimator, metrics))
        log.info("Ridge alpha=%-5s validation RMSE %.3f  MAE %.3f  (%.0fs)", alpha, metrics["rmse"], metrics["mae"],
                 time.time() - started)

    xgb_settings = settings["xgboost"]
    started = time.time()
    xgb = make_impact_pipeline(XGBRegressor(n_estimators=xgb_settings["n_estimators"], max_depth=xgb_settings["max_depth"],
                                            learning_rate=xgb_settings["learning_rate"], subsample=0.8,
                                            colsample_bytree=0.5, tree_method="hist", random_state=seed),
                               xgb_settings["tfidf_max_features"])
    xgb.fit(regression_inputs(train), train[target])
    metrics = regression_metrics(validation[target], predict_impact(xgb, validation))
    candidates.append(("xgboost", dict(xgb_settings), xgb, metrics))
    log.info("XGBoost regressor validation RMSE %.3f  MAE %.3f  (%.0fs)", metrics["rmse"], metrics["mae"],
             time.time() - started)

    best_ridge = min((c for c in candidates if c[0] == "ridge"), key=lambda c: c[3]["rmse"])
    for name, params, estimator, val_metrics in (best_ridge, candidates[-1]):
        results["models"][name] = {"params": params, "validation": val_metrics,
                                   "test": regression_metrics(test[target], predict_impact(estimator, test))}

    # The final choice uses validation RMSE only; test numbers are reported, not used.
    chosen = min((best_ridge, candidates[-1]), key=lambda c: c[3]["rmse"])
    results["selected_model"] = chosen[0]
    save_model(chosen[2], config, "impact_regressor", {"model_type": chosen[0], "params": chosen[1],
                                                       "target": target, "validation": chosen[3]})

    # Predicted vs actual on the test split, grouped by the actual score (for a plot).
    test_predictions = predict_impact(chosen[2], test)
    grouped = pd.DataFrame({"actual": test[target], "predicted": test_predictions}).groupby("actual")["predicted"]
    results["test_predicted_by_actual"] = [{"actual": float(a), "mean_predicted": float(g.mean()),
                                            "p25": float(g.quantile(0.25)), "p75": float(g.quantile(0.75)),
                                            "count": int(g.size)} for a, g in grouped]
    save_json(results, artifact_dir(config, "evaluation") / "regression_metrics.json")
    log.info("Selected impact regressor: %s; test RMSE %.3f, MAE %.3f (mean baseline RMSE %.3f)", chosen[0],
             results["models"][chosen[0]]["test"]["rmse"], results["models"][chosen[0]]["test"]["mae"],
             results["models"]["mean_baseline"]["test"]["rmse"])
    return results


def main():
    setup_logging()
    run_regression(load_config())


if __name__ == "__main__":
    main()
