"""Train the incident-likelihood classifiers and select one on the validation split.

All models use the same features, the same training rows, the same sample weights
and the same preprocessing (fitted on training rows only):
  * logistic_regression - the baseline machine-learning model
  * random_forest
  * xgboost
Each model type has a small hyper-parameter grid (config: models.*.grid). Every grid
point is trained on the TRAIN split and scored on the VALIDATION split; the test
split is not touched here. The best configuration of each type is saved, and the type
with the highest validation PR-AUC becomes the "selected" model.

The selected model's probabilities are then calibrated on the validation split
(Platt scaling on the log-odds), because the asset risk score combines
probabilities and therefore needs them to be on a meaningful scale.

Extra models for the experiments (also trained on TRAIN only, same settings):
  * ablations: the selected model type without one feature group (EPSS, threat
    history, Exploit-DB), to measure what each data source adds
  * refit_train_validation: the selected configuration re-trained on train+validation,
    to see whether more recent training data helps on the test period

Run:  python -m src.models.train_classifier
"""

import os
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, log_loss, roc_auc_score
from sklearn.model_selection import ParameterGrid
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier

from src.config import load_config, split_cutoffs
from src.data.dataset import load_split, sample_negatives
from src.data.preprocess import build_preprocessor, input_columns
from src.data.validate import validate_model_frame
from src.services.artifacts import artifact_dir, save_json, save_model
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)
MODEL_TYPES = ["logistic_regression", "random_forest", "xgboost"]


class LogitCalibratedModel:
    """Platt scaling on the LOG-ODDS of an already fitted model:
        p_calibrated = sigmoid(slope * logit(p_raw) + intercept)
    The slope and intercept are fitted on the validation split. Because the mapping
    is monotonic (slope > 0), the ranking of CVEs - and every ranking metric - is
    unchanged; only the probability values move."""

    def __init__(self, base_model, slope, intercept):
        self.base_model = base_model
        self.slope = float(slope)
        self.intercept = float(intercept)

    def predict_proba(self, features):
        raw = np.clip(self.base_model.predict_proba(features)[:, 1], 1e-12, 1 - 1e-12)
        calibrated = 1.0 / (1.0 + np.exp(-(self.slope * np.log(raw / (1 - raw)) + self.intercept)))
        return np.column_stack([1 - calibrated, calibrated])


def fit_logit_calibration(base_model, frame, config):
    """Fit the Platt slope/intercept on the log-odds of the base model's probabilities."""
    raw = np.clip(predict_probability(base_model, frame, config), 1e-12, 1 - 1e-12)
    log_odds = np.log(raw / (1 - raw)).reshape(-1, 1)
    platt = LogisticRegression(C=1e6, max_iter=1000).fit(log_odds, frame["label"].astype(int))
    return LogitCalibratedModel(base_model, platt.coef_[0][0], platt.intercept_[0])


def make_estimator(model_type, params, config):
    seed = config["project"]["random_seed"]
    settings = config["models"][model_type]
    if model_type == "logistic_regression":
        return LogisticRegression(C=params["C"], max_iter=5000)
    if model_type == "random_forest":
        return RandomForestClassifier(n_estimators=settings["n_estimators"], max_features="sqrt",
                                      min_samples_leaf=params["min_samples_leaf"], max_depth=params["max_depth"],
                                      n_jobs=-1, random_state=seed)
    if model_type == "xgboost":
        return XGBClassifier(n_estimators=settings["n_estimators"], max_depth=params["max_depth"],
                             learning_rate=params["learning_rate"], subsample=settings["subsample"],
                             colsample_bytree=settings["colsample_bytree"], tree_method="hist",
                             n_jobs=os.cpu_count(), random_state=seed, eval_metric="logloss")
    raise ValueError(f"Unknown model type: {model_type}")


def make_pipeline(model_type, params, config, exclude=()):
    return Pipeline([("preprocess", build_preprocessor(config, exclude)),
                     ("model", make_estimator(model_type, params, config))])


def fit_pipeline(pipeline, frame, config, exclude=()):
    columns = input_columns(config, exclude)
    pipeline.fit(frame[columns], frame["label"].astype(int), model__sample_weight=frame["sample_weight"].to_numpy())
    return pipeline


def predict_probability(model, frame, config, exclude=()):
    return model.predict_proba(frame[input_columns(config, exclude)])[:, 1]


def weighted_metrics(labels, scores, weights):
    """PR-AUC, ROC-AUC and log-loss. The validation split is complete (weights are all
    1), so these are the exact validation values."""
    labels = np.asarray(labels).astype(int)
    if labels.min() == labels.max():
        return {"pr_auc": None, "roc_auc": None, "log_loss": None}
    clipped = np.clip(scores, 1e-7, 1 - 1e-7)
    return {
        "pr_auc": float(average_precision_score(labels, scores, sample_weight=weights)),
        "roc_auc": float(roc_auc_score(labels, scores, sample_weight=weights)),
        "log_loss": float(log_loss(labels, clipped, sample_weight=weights)),
    }


def tune_model_type(model_type, train, validation, config):
    """Try every grid point; return (best pipeline, best params, list of all results)."""
    results, best = [], None
    for params in ParameterGrid(config["models"][model_type]["grid"]):
        started = time.time()
        pipeline = fit_pipeline(make_pipeline(model_type, params, config), train, config)
        scores = predict_probability(pipeline, validation, config)
        metrics = weighted_metrics(validation["label"], scores, validation["sample_weight"])
        metrics.update({"model_type": model_type, "params": params, "seconds": round(time.time() - started, 1)})
        results.append(metrics)
        log.info("%-20s %-45s validation PR-AUC %.4f  ROC-AUC %.4f  (%.0fs)", model_type, str(params),
                 metrics["pr_auc"] or float("nan"), metrics["roc_auc"] or float("nan"), metrics["seconds"])
        if best is None or (metrics["pr_auc"] or -1) > (best[2]["pr_auc"] or -1):
            best = (pipeline, params, metrics)
    return best[0], best[1], best[2], results


def run_training(config):
    train = load_split(config, "train")
    validation = load_split(config, "validation")
    for frame in (train, validation):
        validate_model_frame(frame, config, require_label=True)
    log.info("Train: %d rows (%d positives); validation: %d rows (%d positives)",
             len(train), int(train["label"].sum()), len(validation), int(validation["label"].sum()))

    selection_metric = config["models"]["selection_metric"]
    summary = {"selection_metric": selection_metric, "grid_results": [], "best": {},
               "train_cutoffs": [f"{c:%Y-%m-%d}" for c in split_cutoffs(config, "train")],
               "validation_cutoffs": [f"{c:%Y-%m-%d}" for c in split_cutoffs(config, "validation")],
               "train_rows": len(train), "train_positives": int(train["label"].sum()),
               "validation_rows": len(validation), "validation_positives": int(validation["label"].sum())}

    best_by_type = {}
    for model_type in MODEL_TYPES:
        pipeline, params, metrics, results = tune_model_type(model_type, train, validation, config)
        best_by_type[model_type] = (pipeline, params, metrics)
        summary["grid_results"].extend(results)
        summary["best"][model_type] = {"params": params, "validation": metrics}
        save_model(pipeline, config, model_type, {"model_type": model_type, "params": params,
                                                  "validation": metrics, "features": input_columns(config)})

    # Select the model type with the best validation metric (decided before testing).
    selected_type = max(best_by_type, key=lambda t: best_by_type[t][2][selection_metric] or -1)
    selected_pipeline, selected_params, _ = best_by_type[selected_type]
    summary["selected_model"] = selected_type
    log.info("Selected model: %s %s", selected_type, selected_params)

    # Calibrate the selected model's probabilities on the validation split. The model
    # itself is not re-trained; only the sigmoid on its log-odds is fitted.
    calibrated = fit_logit_calibration(selected_pipeline, validation, config)
    summary["calibration"] = {"method": "Platt scaling on log-odds", "fitted_on": "validation split",
                              "slope": calibrated.slope, "intercept": calibrated.intercept}
    save_model(calibrated, config, "selected_calibrated",
               {"model_type": selected_type, "params": selected_params, "calibration": summary["calibration"],
                "features": input_columns(config)})
    log.info("Calibration (Platt on log-odds, validation split): slope %.3f, intercept %.3f",
             calibrated.slope, calibrated.intercept)

    # Ablations: the selected configuration without one feature group.
    summary["ablations"] = {}
    for name, removed in config["models"]["ablations"].items():
        pipeline = fit_pipeline(make_pipeline(selected_type, selected_params, config, exclude=removed), train, config, removed)
        metrics = weighted_metrics(validation["label"], predict_probability(pipeline, validation, config, removed),
                                   validation["sample_weight"])
        summary["ablations"][name] = {"removed_features": removed, "validation": metrics}
        save_model(pipeline, config, f"ablation_{name}", {"model_type": selected_type, "params": selected_params,
                                                          "removed_features": removed,
                                                          "features": input_columns(config, removed)})
        log.info("Ablation %-25s validation PR-AUC %.4f", name, metrics["pr_auc"] or float("nan"))

    # Sensitivity 1: the same configuration trained on train + validation (uncalibrated).
    # Validation negatives are sampled at the same rate as the training negatives.
    rate = config["study"]["negative_sample_rate"]
    sampled_validation = pd.concat([sample_negatives(group, rate, config["project"]["random_seed"] + cutoff.toordinal())
                                    for cutoff, group in validation.groupby("cutoff")], ignore_index=True)
    combined = pd.concat([train, sampled_validation], ignore_index=True)
    refit = fit_pipeline(make_pipeline(selected_type, selected_params, config), combined, config)
    save_model(refit, config, "refit_train_validation", {"model_type": selected_type, "params": selected_params,
                                                         "trained_on": "train + validation",
                                                         "features": input_columns(config)})

    # Sensitivity 2: without the first two training cutoffs (2022-01-01 and 2022-04-01),
    # when CISA was still back-filling the new KEV catalogue with many old CVEs.
    later = train[train["cutoff"] >= pd.Timestamp("2022-07-01")]
    no_buildout = fit_pipeline(make_pipeline(selected_type, selected_params, config), later, config)
    save_model(no_buildout, config, "sensitivity_without_kev_buildout",
               {"model_type": selected_type, "params": selected_params,
                "trained_on": "train cutoffs from 2022-07-01", "features": input_columns(config)})
    summary["sensitivity_without_kev_buildout"] = {
        "train_rows": len(later), "train_positives": int(later["label"].sum()),
        "validation": weighted_metrics(validation["label"], predict_probability(no_buildout, validation, config),
                                       validation["sample_weight"])}

    save_json(summary, artifact_dir(config, "models") / "training_summary.json")
    log.info("Training finished; models saved in %s", artifact_dir(config, "models"))
    return summary


def main():
    setup_logging()
    run_training(load_config())


if __name__ == "__main__":
    main()
