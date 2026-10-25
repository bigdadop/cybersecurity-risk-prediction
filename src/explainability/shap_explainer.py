"""SHAP explanations for the selected likelihood model.

What SHAP measures (in one sentence): for one prediction, how much each feature
pushed the model's raw score up or down compared with the model's average score.
For XGBoost the raw score is in log-odds, and the SHAP values of a prediction add up
exactly to (raw score - average raw score).

What SHAP does NOT measure: causes. A large SHAP value for 'kev_vendor_prior_count'
means the MODEL relies on the vendor's KEV history; it does not prove that a vendor's
history causes exploitation, and it does not explain why an attack happened.

The explanations are computed for the selected model BEFORE calibration. Calibration
(a sigmoid) only re-scales the score monotonically, so the order of the predictions
and the direction of every contribution stay the same.

Outputs (artifacts/explainability/):
  global_importance.csv          mean |SHAP| per transformed column and per original feature
  global_importance_by_feature.csv
  stability.json                 how similar the feature ranking is between test cutoffs
  shap_sample.parquet            SHAP values of a test sample, for the dashboard plot
  explainer_info.json            model type, base value, sample size, additivity check

Run:  python -m src.explainability.shap_explainer
"""

import numpy as np
import pandas as pd
import shap
from scipy.stats import spearmanr

from src.config import load_config
from src.data.dataset import split_files
from src.data.feature_engineering import CATEGORICAL_FEATURES, describe_feature
from src.data.preprocess import input_columns, readable_name, source_feature
from src.services.artifacts import artifact_dir, load_json, load_model, save_json
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)


def selected_pipeline(config):
    """The selected model type's (uncalibrated) pipeline and its type name."""
    summary = load_json(artifact_dir(config, "models") / "training_summary.json")
    if summary is None:
        raise FileNotFoundError("training_summary.json not found. Run: python -m src.models.train_classifier")
    model_type = summary["selected_model"]
    return load_model(config, model_type), model_type


class ModelExplainer:
    """Wraps the fitted preprocessor + the SHAP explainer for the selected model."""

    def __init__(self, pipeline, model_type, config, background=None):
        self.config = config
        self.preprocess = pipeline.named_steps["preprocess"]
        self.model = pipeline.named_steps["model"]
        self.model_type = model_type
        self.columns = list(self.preprocess.get_feature_names_out())
        self.readable = [readable_name(c) for c in self.columns]
        self.sources = [source_feature(c) for c in self.columns]
        if model_type in ("xgboost", "random_forest"):
            self.explainer = shap.TreeExplainer(self.model)
        else:  # logistic regression: exact SHAP values for a linear model
            if background is None:
                raise ValueError("A background sample is needed to explain a linear model")
            self.explainer = shap.LinearExplainer(self.model, self.transform(background))

    def transform(self, frame):
        return np.asarray(self.preprocess.transform(frame[input_columns(self.config)]), dtype=float)

    def shap_values(self, frame):
        """(matrix, SHAP values for the positive class, base value)."""
        matrix = self.transform(frame)
        values = self.explainer.shap_values(matrix)
        base = self.explainer.expected_value
        if isinstance(values, list):  # older SHAP: one array per class
            values = values[1]
        if values.ndim == 3:  # (rows, features, classes)
            values = values[:, :, 1]
        base = np.atleast_1d(base)
        return matrix, values, float(base[-1])

    def grouped(self, values):
        """Sum SHAP values of the columns that come from the same original feature."""
        frame = pd.DataFrame(values, columns=self.columns)
        return frame.T.groupby(pd.Series(self.sources, index=self.columns)).sum().T


def feature_value_text(row, feature):
    """The original (untransformed) value of a feature for display."""
    value = row.get(feature)
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return "missing"
    if feature in ("epss_score", "epss_change_30d"):
        return f"{value:.4f}"
    if feature == "epss_percentile":
        return f"{value:.1%}"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def plain_language(feature, value_text, contribution):
    direction = "raised" if contribution > 0 else "lowered"
    return f"{describe_feature(feature)} = {value_text} {direction} the estimate"


def explain_rows(explainer, frame, top_k):
    """Top-k feature contributions (grouped by original feature) for each row of `frame`."""
    if len(frame) == 0:
        return pd.DataFrame(columns=["cve_id", "cutoff", "position", "feature", "value", "shap_value", "explanation"])
    _, values, _ = explainer.shap_values(frame)
    grouped = explainer.grouped(values)
    rows = []
    records = frame.reset_index(drop=True)
    for i in range(len(records)):
        contributions = grouped.iloc[i]
        order = contributions.abs().sort_values(ascending=False).index[:top_k]
        for position, feature in enumerate(order, start=1):
            value_text = feature_value_text(records.iloc[i], feature)
            rows.append({"cve_id": records.at[i, "cve_id"], "cutoff": records.at[i, "cutoff"], "position": position,
                         "feature": feature, "value": value_text, "shap_value": float(contributions[feature]),
                         "explanation": plain_language(feature, value_text, contributions[feature])})
    return pd.DataFrame(rows)


def test_sample(config, seed):
    """All test positives plus a random sample of test negatives (spread over cutoffs)."""
    files = split_files(config, "test")
    per_cutoff = max(1, config["explainability"]["background_negatives"] // len(files))
    rng = np.random.default_rng(seed)
    parts = []
    for path in files:
        frame = pd.read_parquet(path)
        negatives = frame.index[frame["label"] == 0]
        chosen = rng.choice(negatives, size=min(per_cutoff, len(negatives)), replace=False)
        parts.append(pd.concat([frame[frame["label"] == 1], frame.loc[chosen]]))
    return pd.concat(parts, ignore_index=True)


def stability_between_cutoffs(grouped_abs, cutoffs, top_n=10):
    """Spearman correlation of the feature-importance ranking between every pair of
    test cutoffs, and the overlap of their top-10 features."""
    by_cutoff = grouped_abs.groupby(cutoffs.to_numpy()).mean()
    labels = list(by_cutoff.index)
    pairs, overlaps = [], []
    for i in range(len(labels)):
        for j in range(i + 1, len(labels)):
            a, b = by_cutoff.iloc[i], by_cutoff.iloc[j]
            pairs.append(float(spearmanr(a, b).statistic))
            top_a, top_b = set(a.nlargest(top_n).index), set(b.nlargest(top_n).index)
            overlaps.append(len(top_a & top_b) / top_n)
    return {
        "cutoffs": [f"{c:%Y-%m-%d}" if hasattr(c, "strftime") else str(c) for c in labels],
        "mean_pairwise_spearman": float(np.mean(pairs)) if pairs else None,
        "min_pairwise_spearman": float(np.min(pairs)) if pairs else None,
        "mean_top10_overlap": float(np.mean(overlaps)) if overlaps else None,
        "top_features_by_cutoff": {(f"{c:%Y-%m-%d}" if hasattr(c, "strftime") else str(c)): list(by_cutoff.loc[c].nlargest(top_n).index)
                                   for c in labels},
    }


def make_explainer(config):
    pipeline, model_type = selected_pipeline(config)
    background = None
    if model_type == "logistic_regression":
        background = pd.read_parquet(split_files(config, "validation")[0]).sample(2000, random_state=0)
    return ModelExplainer(pipeline, model_type, config, background)


def run_explainability(config):
    seed = config["project"]["random_seed"]
    explainer = make_explainer(config)
    sample = test_sample(config, seed)
    matrix, values, base = explainer.shap_values(sample)
    log.info("SHAP values for %d test CVEs (%d positives), model %s", len(sample), int(sample["label"].sum()),
             explainer.model_type)

    # Additivity check: base value + sum of SHAP values = the model's raw score.
    additivity = None
    if explainer.model_type == "xgboost":
        raw = explainer.model.predict(matrix, output_margin=True)
        additivity = float(np.max(np.abs(base + values.sum(axis=1) - raw)))
        log.info("Additivity check: largest |base + sum(SHAP) - raw score| = %.2e", additivity)

    out = artifact_dir(config, "explainability")
    column_importance = pd.DataFrame({"column": explainer.columns, "feature": explainer.readable,
                                      "source_feature": explainer.sources,
                                      "mean_abs_shap": np.abs(values).mean(axis=0)}).sort_values("mean_abs_shap", ascending=False)
    column_importance.to_csv(out / "global_importance.csv", index=False)

    grouped = explainer.grouped(values)
    grouped_abs = grouped.abs()
    by_feature = pd.DataFrame({"feature": grouped_abs.columns, "mean_abs_shap": grouped_abs.mean().to_numpy(),
                               "mean_abs_shap_positives": grouped_abs[sample["label"].to_numpy() == 1].mean().to_numpy()})
    by_feature["description"] = by_feature["feature"].map(describe_feature)
    by_feature = by_feature.sort_values("mean_abs_shap", ascending=False)
    by_feature.to_csv(out / "global_importance_by_feature.csv", index=False)

    stability = stability_between_cutoffs(grouped_abs, sample["cutoff"])
    save_json(stability, out / "stability.json")

    # A compact long table for the dashboard's SHAP summary plot (top 15 columns).
    top_columns = column_importance["column"].head(15).tolist()
    index = [explainer.columns.index(c) for c in top_columns]
    long_rows = []
    for k, column in zip(index, top_columns):
        feature_values = matrix[:, k]
        spread = feature_values.max() - feature_values.min()
        scaled = (feature_values - feature_values.min()) / spread if spread > 0 else np.zeros_like(feature_values)
        long_rows.append(pd.DataFrame({"feature": readable_name(column), "shap_value": values[:, k],
                                       "feature_value_scaled": scaled, "label": sample["label"].to_numpy()}))
    pd.concat(long_rows, ignore_index=True).to_parquet(out / "shap_sample.parquet", index=False)

    save_json({"model_type": explainer.model_type, "explained_output": "raw score (log-odds) before calibration",
               "base_value": base, "sample_rows": len(sample), "sample_positives": int(sample["label"].sum()),
               "max_additivity_error": additivity, "categorical_features": CATEGORICAL_FEATURES},
              out / "explainer_info.json")
    save_summary_plot(values, matrix, explainer, config)
    log.info("Top features by mean |SHAP|: %s", ", ".join(by_feature["feature"].head(8)))
    log.info("Explanation stability across test cutoffs: mean Spearman %.2f, mean top-10 overlap %.0f%%",
             stability["mean_pairwise_spearman"], 100 * stability["mean_top10_overlap"])
    return by_feature, stability


def save_summary_plot(values, matrix, explainer, config):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    shap.summary_plot(values, matrix, feature_names=explainer.readable, max_display=15, show=False, plot_size=(9, 7))
    plt.title("SHAP summary - selected model (test sample)")
    plt.tight_layout()
    plt.savefig(artifact_dir(config, "figures") / "shap_summary.png", dpi=130)
    plt.close("all")


def main():
    setup_logging()
    run_explainability(load_config())


if __name__ == "__main__":
    main()
