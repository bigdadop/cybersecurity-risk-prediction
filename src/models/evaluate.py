"""Evaluate every method on the held-out TEST cutoffs (run once, after training).

All methods score exactly the same eligible CVEs at every test cutoff:
  baselines      cvss_ranking, epss_ranking
  models         logistic_regression, random_forest, xgboost (best grid point of each)
  selected       selected_calibrated (selected model after probability calibration)
  experiments    ablation_* (selected model without one data source),
                 refit_train_validation (selected configuration trained on train+validation)

Metrics (why each one is used is explained in reports/methodology.md):
  PR-AUC (average precision)  main metric; suits rare positives (~0.01% of CVEs)
  ROC-AUC                     ranking quality, reported for completeness
  precision@k / recall@k      "if a team reviews the top k CVEs, how many get exploited?"
  Brier score + calibration   are the probabilities meaningful? (models only)
  bootstrap 95% intervals     uncertainty from the small number of positives
A metric that is undefined (for example no positives at a cutoff) is reported as
missing, never as 0 or 1.

Run:  python -m src.models.evaluate
"""

import numpy as np
import pandas as pd
from scipy.stats import spearmanr
from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score, roc_curve

from src.config import load_config
from src.data.dataset import load_split, test_cutoff_files
from src.data.feature_engineering import prepare_static_features
from src.data.ingest import load_interim_tables
from src.data.synthetic_inventory import load_inventory, open_vulnerabilities_on
from src.data.validate import validate_model_frame
from src.models.baselines import BASELINES
from src.models.train_classifier import predict_probability
from src.services.artifacts import artifact_dir, load_json, load_model, save_json
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)
MAIN_METHODS = ["cvss_ranking", "epss_ranking", "logistic_regression", "random_forest", "xgboost", "selected_calibrated"]


# ---------------------------------------------------------------------------
# Metric functions (pure functions, unit-tested in tests/test_evaluation.py)
# ---------------------------------------------------------------------------
def has_both_classes(labels):
    labels = np.asarray(labels)
    return labels.size > 0 and labels.min() != labels.max()


def safe_roc_auc(labels, scores):
    """ROC-AUC, or None when it is undefined (only one class present)."""
    return float(roc_auc_score(labels, scores)) if has_both_classes(labels) else None


def safe_pr_auc(labels, scores):
    """Average precision (PR-AUC), or None when there are no positives."""
    labels = np.asarray(labels)
    if labels.size == 0 or labels.sum() == 0:
        return None
    return float(average_precision_score(labels, scores))


def precision_recall_at_k(labels, scores, k):
    """Precision and recall among the top-k scores, fair to ties.

    If several CVEs share the score at position k (common with CVSS), we count the
    EXPECTED number of positives under a random order of the tied CVEs, instead of
    letting an arbitrary sort order decide. Returns (precision, recall, hits)."""
    labels = np.asarray(labels, dtype=float)
    scores = np.asarray(scores, dtype=float)
    if labels.size == 0:
        return None, None, None
    k = min(int(k), labels.size)
    kth_score = np.partition(scores, labels.size - k)[labels.size - k]
    above = scores > kth_score
    tied = scores == kth_score
    free_slots = k - above.sum()
    hits = labels[above].sum() + labels[tied].sum() * free_slots / tied.sum()
    total_positives = labels.sum()
    recall = hits / total_positives if total_positives > 0 else None
    return float(hits / k), (float(recall) if recall is not None else None), float(hits)


def brier_score(labels, probabilities):
    labels = np.asarray(labels, dtype=float)
    return float(np.mean((np.asarray(probabilities, dtype=float) - labels) ** 2)) if labels.size else None


def calibration_bins(labels, probabilities, n_bins=10):
    """Reliability table with equal-count (quantile) bins, because almost all
    predicted probabilities are tiny. Each bin: mean prediction vs observed rate."""
    frame = pd.DataFrame({"y": np.asarray(labels, dtype=float), "p": np.asarray(probabilities, dtype=float)})
    frame["bin"] = pd.qcut(frame["p"].rank(method="first"), q=n_bins, labels=False)
    table = frame.groupby("bin").agg(mean_predicted=("p", "mean"), observed_rate=("y", "mean"),
                                     count=("y", "size"), positives=("y", "sum")).reset_index(drop=True)
    expected_calibration_error = float(np.sum(table["count"] * (table["mean_predicted"] - table["observed_rate"]).abs())
                                       / table["count"].sum())
    return table.to_dict(orient="records"), expected_calibration_error


def curve_points(labels, scores, kind, max_points=400):
    """Down-sampled ROC or precision-recall curve points for plotting."""
    if not has_both_classes(labels):
        return None
    if kind == "roc":
        x, y, _ = roc_curve(labels, scores)
    else:
        precision, recall, _ = precision_recall_curve(labels, scores)
        x, y = recall[::-1], precision[::-1]
    keep = np.unique(np.linspace(0, len(x) - 1, min(max_points, len(x))).astype(int))
    return {"x": x[keep].round(6).tolist(), "y": y[keep].round(6).tolist()}


def confusion_at_budget(labels, scores, budget):
    """Flag the `budget` highest-scored CVEs (ties broken by order) and count outcomes."""
    labels = np.asarray(labels, dtype=int)
    flagged = np.zeros(labels.size, dtype=bool)
    flagged[np.argsort(-np.asarray(scores, dtype=float), kind="stable")[:min(budget, labels.size)]] = True
    return {"tp": int((flagged & (labels == 1)).sum()), "fp": int((flagged & (labels == 0)).sum()),
            "fn": int((~flagged & (labels == 1)).sum()), "tn": int((~flagged & (labels == 0)).sum())}


def positive_bootstrap(labels, scores_by_method, n_samples, seed, draws=None):
    """Bootstrap confidence intervals for PR-AUC and ROC-AUC.

    The positives (a few hundred) are resampled with replacement while the ~2 million
    negatives are held fixed: almost all of the uncertainty comes from the small
    number of positives. The same resampled positives are used for every method, so
    differences between methods are paired. With all positives used once (pass
    draws = [[0, 1, ..., P-1]]) the formulas give exactly the scikit-learn PR-AUC
    and ROC-AUC, which tests/test_evaluation.py checks."""
    labels = np.asarray(labels, dtype=int)
    positive_index = np.flatnonzero(labels == 1)
    if draws is None:
        rng = np.random.default_rng(seed)
        draws = rng.integers(0, positive_index.size, size=(n_samples, positive_index.size))
    n_samples = len(draws)
    samples = {}
    for method, scores in scores_by_method.items():
        scores = np.asarray(scores, dtype=float)
        negatives = np.sort(scores[labels == 0])
        positives = scores[positive_index]
        neg_below = np.searchsorted(negatives, positives, side="left")
        neg_equal = np.searchsorted(negatives, positives, side="right") - neg_below
        neg_at_or_above = negatives.size - neg_below
        auc_part = (neg_below + 0.5 * neg_equal) / negatives.size
        pr_values, roc_values = np.empty(n_samples), np.empty(n_samples)
        for b in range(n_samples):
            chosen = positives[draws[b]]
            ordered = np.sort(chosen)
            pos_at_or_above = chosen.size - np.searchsorted(ordered, chosen, side="left")
            precision = pos_at_or_above / (pos_at_or_above + neg_at_or_above[draws[b]])
            pr_values[b] = precision.mean()
            roc_values[b] = auc_part[draws[b]].mean()
        samples[method] = {"pr_auc": pr_values, "roc_auc": roc_values}
    return samples


def interval(values):
    return [float(np.percentile(values, 2.5)), float(np.percentile(values, 97.5))]


# ---------------------------------------------------------------------------
# Running the evaluation
# ---------------------------------------------------------------------------
def load_methods(config):
    """{method name: (fitted model, excluded features)} for every saved model."""
    models = {}
    for name in ["logistic_regression", "random_forest", "xgboost", "selected_calibrated", "refit_train_validation",
                 "sensitivity_without_kev_buildout"]:
        models[name] = (load_model(config, name), [])
    for name, removed in config["models"]["ablations"].items():
        models[f"ablation_{name}"] = (load_model(config, f"ablation_{name}"), removed)
    return models


def score_frame(frame, models, config):
    scores = {name: function(frame) for name, function in BASELINES.items()}
    for name, (model, removed) in models.items():
        scores[name] = predict_probability(model, frame, config, removed)
    return scores


def validation_f1_threshold(config, models):
    """Probability threshold that maximises (weighted) F1 on the validation split,
    for a threshold-based confusion matrix. Chosen without looking at the test data."""
    validation = load_split(config, "validation")
    model, removed = models["selected_calibrated"]
    probabilities = predict_probability(model, validation, config, removed)
    order = np.argsort(-probabilities)
    labels = validation["label"].to_numpy()[order]
    weights = validation["sample_weight"].to_numpy()[order]
    true_positives = np.cumsum(labels * weights)
    flagged = np.cumsum(weights)
    precision = true_positives / flagged
    recall = true_positives / (labels * weights).sum()
    f1 = np.where(precision + recall > 0, 2 * precision * recall / (precision + recall), 0)
    best = int(np.argmax(f1))
    return float(probabilities[order][best]), float(f1[best])


def asset_level_rows(cutoff, frame, selected_scores, inventory):
    """SEMI-SYNTHETIC asset check for one test cutoff. For each synthetic asset: did one
    of its open, not-yet-listed CVEs get added to KEV within the horizon (REAL outcome)?
    Compared rankings: the model's asset likelihood, the highest CVSS score of the open
    CVEs, and the number of open CVEs. The asset-CVE assignment is simulated."""
    assets, asset_vulns, static = inventory
    open_vulns = open_vulnerabilities_on(cutoff, assets, asset_vulns, static)
    lookup = pd.DataFrame({"cve_id": frame["cve_id"], "p": selected_scores, "label": frame["label"],
                           "cvss": frame["cvss3_base"].fillna(frame["cvss2_base"]).fillna(0)})
    vulns = open_vulns.merge(lookup, on="cve_id", how="inner")  # test frames hold only not-yet-listed CVEs
    per_asset = vulns.groupby("asset_id").agg(
        hit=("label", "max"), max_cvss=("cvss", "max"), open_cve_count=("cve_id", "size"),
        model_likelihood=("p", lambda p: float(-np.expm1(np.log1p(-np.clip(p, 0, 0.999999)).sum()))))
    present = assets.loc[assets["deployed_date"] < cutoff, ["asset_id"]]
    per_asset = present.merge(per_asset.reset_index(), on="asset_id", how="left").fillna(
        {"hit": 0, "max_cvss": 0.0, "open_cve_count": 0, "model_likelihood": 0.0})
    per_asset["cutoff"] = cutoff
    hit_cves = vulns.loc[vulns["label"] == 1, "cve_id"].unique().tolist()
    return per_asset, hit_cves


def summarise_asset_check(rows, hit_cves, budget=25):
    labels = rows["hit"].astype(int).to_numpy()
    result = {"data": "semi-synthetic: real KEV outcomes, simulated asset inventory and patching",
              "asset_quarters": int(len(rows)), "asset_quarters_hit": int(labels.sum()),
              "distinct_cves_causing_hits": len(set(hit_cves)), "methods": {}}
    for method in ("model_likelihood", "max_cvss", "open_cve_count"):
        per_cutoff = [precision_recall_at_k(g["hit"], g[method], budget)[0] for _, g in rows.groupby("cutoff")]
        result["methods"][method] = {"roc_auc": safe_roc_auc(labels, rows[method]), "pr_auc": safe_pr_auc(labels, rows[method]),
                                     f"mean_precision_at_{budget}": float(np.mean(per_cutoff))}
    return result


def run_evaluation(config):
    models = load_methods(config)
    k_values = config["study"]["k_values"]
    budget = config["evaluation"]["alert_budget_per_cutoff"]
    training = load_json(artifact_dir(config, "models") / "training_summary.json", {})
    selected_type = training.get("selected_model", "xgboost")
    threshold, validation_f1 = validation_f1_threshold(config, models)
    tables = load_interim_tables(config)
    assets, _, asset_vulns = load_inventory(config)
    inventory = (assets, asset_vulns, prepare_static_features(tables, config))
    asset_rows, asset_hit_cves = [], []

    per_cutoff_rows, agreement_rows, top_rows, positive_rows = [], [], [], []
    pooled_labels, pooled_cutoffs, pooled_scores = [], [], {}
    confusion_budget = {}
    confusion_threshold = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}

    for path in test_cutoff_files(config):
        frame = pd.read_parquet(path)
        validate_model_frame(frame, config, require_label=True)
        cutoff = f"{frame['cutoff'].iloc[0]:%Y-%m-%d}"
        labels = frame["label"].to_numpy(dtype=int)
        scores = score_frame(frame, models, config)

        for method, values in scores.items():
            row = {"cutoff": cutoff, "method": method, "eligible_cves": len(frame), "positives": int(labels.sum()),
                   "prevalence": float(labels.mean()), "pr_auc": safe_pr_auc(labels, values),
                   "roc_auc": safe_roc_auc(labels, values)}
            for k in k_values:
                row[f"precision_at_{k}"], row[f"recall_at_{k}"], row[f"hits_at_{k}"] = precision_recall_at_k(labels, values, k)
            per_cutoff_rows.append(row)
            counts = confusion_at_budget(labels, values, budget)
            totals = confusion_budget.setdefault(method, {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
            for key in totals:
                totals[key] += counts[key]
            pooled_scores.setdefault(method, []).append(values.astype(np.float64))

        flagged = scores["selected_calibrated"] >= threshold
        confusion_threshold["tp"] += int((flagged & (labels == 1)).sum())
        confusion_threshold["fp"] += int((flagged & (labels == 0)).sum())
        confusion_threshold["fn"] += int((~flagged & (labels == 1)).sum())
        confusion_threshold["tn"] += int((~flagged & (labels == 0)).sum())

        # Research question 1: how different is the ML ranking from CVSS / EPSS rankings?
        selected = scores["selected_calibrated"]
        top = set(np.argsort(-selected)[:100])
        for baseline in ("cvss_ranking", "epss_ranking"):
            baseline_top = set(np.argsort(-scores[baseline], kind="stable")[:100])
            agreement_rows.append({"cutoff": cutoff, "compared_with": baseline,
                                   "spearman_correlation": float(spearmanr(selected, scores[baseline]).statistic),
                                   "top100_overlap": len(top & baseline_top)})

        # Where did the real KEV additions rank under each method?
        ranks = {m: pd.Series(-scores[m]).rank(method="average").to_numpy() for m in MAIN_METHODS}
        for index in np.flatnonzero(labels == 1):
            entry = {"cutoff": cutoff, "cve_id": frame["cve_id"].iloc[index], "eligible_cves": len(frame)}
            entry.update({f"rank_{m}": float(ranks[m][index]) for m in MAIN_METHODS})
            positive_rows.append(entry)

        # Top predictions of the selected model (shown on the dashboard).
        best = np.argsort(-selected)[:50]
        top_frame = frame.iloc[best][["cve_id", "cutoff", "label", "cvss3_base", "cvss2_base", "epss_score",
                                      "exploitdb_has_exploit", "vendor", "cna"]].copy()
        top_frame["predicted_probability"] = selected[best]
        top_frame["rank_selected"] = np.arange(1, len(best) + 1)
        top_frame["rank_cvss"] = ranks["cvss_ranking"][best]
        top_frame["rank_epss"] = ranks["epss_ranking"][best]
        top_rows.append(top_frame)

        rows, hit_cves = asset_level_rows(frame["cutoff"].iloc[0], frame, selected, inventory)
        asset_rows.append(rows)
        asset_hit_cves.extend(hit_cves)

        pooled_labels.append(labels)
        pooled_cutoffs.append(np.full(labels.size, cutoff))
        log.info("Test cutoff %s: %d CVEs, %d positives, selected PR-AUC %s, EPSS PR-AUC %s, CVSS PR-AUC %s",
                 cutoff, len(frame), labels.sum(), fmt(safe_pr_auc(labels, selected)),
                 fmt(safe_pr_auc(labels, scores["epss_ranking"])), fmt(safe_pr_auc(labels, scores["cvss_ranking"])))

    labels = np.concatenate(pooled_labels)
    pooled = {method: np.concatenate(values) for method, values in pooled_scores.items()}
    per_cutoff = pd.DataFrame(per_cutoff_rows)
    out = artifact_dir(config, "evaluation")

    # Pooled metrics over all test cutoffs.
    bootstrap = positive_bootstrap(labels, pooled, config["evaluation"]["bootstrap_samples"], config["project"]["random_seed"])
    summary_rows = []
    for method, values in pooled.items():
        rows = per_cutoff[per_cutoff["method"] == method]
        row = {"method": method, "test_rows": int(labels.size), "positives": int(labels.sum()),
               "pr_auc": safe_pr_auc(labels, values), "pr_auc_ci95": interval(bootstrap[method]["pr_auc"]),
               "roc_auc": safe_roc_auc(labels, values), "roc_auc_ci95": interval(bootstrap[method]["roc_auc"]),
               "mean_cutoff_pr_auc": float(rows["pr_auc"].dropna().mean()),
               "min_cutoff_pr_auc": float(rows["pr_auc"].dropna().min()),
               "max_cutoff_pr_auc": float(rows["pr_auc"].dropna().max())}
        for k in k_values:
            row[f"mean_precision_at_{k}"] = float(rows[f"precision_at_{k}"].mean())
            row[f"total_hits_at_{k}"] = float(rows[f"hits_at_{k}"].sum())
            row[f"recall_at_{k}"] = float(rows[f"hits_at_{k}"].sum() / rows["positives"].sum())
        row["brier"] = brier_score(labels, values) if method not in BASELINES else None
        summary_rows.append(row)
    summary = pd.DataFrame(summary_rows)

    comparisons = {}
    for other in ("epss_ranking", "cvss_ranking", "logistic_regression"):
        for metric in ("pr_auc", "roc_auc"):
            difference = bootstrap["selected_calibrated"][metric] - bootstrap[other][metric]
            comparisons[f"selected_minus_{other}_{metric}"] = {
                "ci95": interval(difference), "share_of_samples_selected_better": float((difference > 0).mean())}

    # Calibration of the selected model before and after Platt scaling.
    raw = pooled[selected_type]
    calibrated = pooled["selected_calibrated"]
    raw_bins, raw_ece = calibration_bins(labels, raw, config["evaluation"]["calibration_bins"])
    cal_bins, cal_ece = calibration_bins(labels, calibrated, config["evaluation"]["calibration_bins"])
    calibration = {
        "selected_model": selected_type,
        "uncalibrated": {"brier": brier_score(labels, raw), "ece": raw_ece, "bins": raw_bins,
                         "mean_predicted": float(raw.mean())},
        "calibrated": {"brier": brier_score(labels, calibrated), "ece": cal_ece, "bins": cal_bins,
                       "mean_predicted": float(calibrated.mean())},
        "observed_positive_rate": float(labels.mean()),
    }

    curves = {method: {"roc": curve_points(labels, pooled[method], "roc"), "pr": curve_points(labels, pooled[method], "pr")}
              for method in MAIN_METHODS}

    per_cutoff.to_csv(out / "metrics_per_cutoff.csv", index=False)
    summary.to_csv(out / "metrics_summary.csv", index=False)
    pd.DataFrame(agreement_rows).to_csv(out / "ranking_agreement.csv", index=False)
    pd.DataFrame(positive_rows).to_csv(out / "positive_ranks.csv", index=False)
    pd.concat(top_rows, ignore_index=True).to_parquet(out / "test_top_predictions.parquet", index=False)
    save_json(curves, out / "curves.json")
    save_json(calibration, out / "calibration.json")
    save_json({"alert_budget_per_cutoff": budget, "by_method": confusion_budget,
               "selected_at_validation_f1_threshold": {"threshold": threshold, "validation_f1": validation_f1,
                                                       **confusion_threshold}},
              out / "confusion.json")
    asset_check = summarise_asset_check(pd.concat(asset_rows, ignore_index=True), asset_hit_cves)
    save_json(asset_check, out / "asset_semisynthetic_check.json")
    save_json({"selected_model": selected_type, "test_cutoffs": sorted(set(np.concatenate(pooled_cutoffs))),
               "test_rows": int(labels.size), "test_positives": int(labels.sum()),
               "prevalence": float(labels.mean()), "bootstrap_samples": config["evaluation"]["bootstrap_samples"],
               "paired_comparisons": comparisons, "metrics": summary.to_dict(orient="records")},
              out / "evaluation_summary.json")
    log.info("Pooled test results:\n%s", summary[["method", "pr_auc", "roc_auc", "mean_precision_at_100", "recall_at_100"]]
             .to_string(index=False))
    return summary


def fmt(value):
    return "n/a" if value is None else f"{value:.4f}"


def main():
    setup_logging()
    run_evaluation(load_config())


if __name__ == "__main__":
    main()
