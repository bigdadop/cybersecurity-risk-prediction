"""Experiment: how much would a naive pipeline overstate performance?

A "naive" pipeline takes every NVD field from today's snapshot as if it had always
been there (no "usable from" dates). This leaks future information: NVD often
analyses or re-scores a CVE right after CISA lists it in KEV, so today's snapshot
knows things that were unknown on the cutoff date.

This module rebuilds the train and test features the naive way, trains the SAME
model configuration as the selected model, and compares its test metrics with the
honest (time-gated) pipeline. Nothing here is used by the real pipeline.

Run:  python -m src.models.leakage_experiment
"""

import numpy as np
import pandas as pd

from src.config import load_config, project_path, split_cutoffs
from src.data.dataset import build_cutoff, sample_negatives, test_cutoff_files
from src.data.feature_engineering import prepare_static_features
from src.data.ingest import load_interim_tables, load_manifest
from src.models.evaluate import safe_pr_auc, safe_roc_auc
from src.models.train_classifier import fit_pipeline, make_pipeline, predict_probability
from src.services.artifacts import artifact_dir, load_json, load_model, save_json
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)


def naive_static(static):
    """Pretend every NVD field existed from the CVE's publication date (the leak)."""
    naive = static.copy()
    naive["nvd_cvss3_from"] = naive["published"].where(naive["nvd_cvss3_base"].notna())
    naive["nvd_cvss2_from"] = naive["published"].where(naive["nvd_cvss2_base"].notna())
    naive["nvd_cpe_from"] = naive["published"].where(naive["n_products"] > 0)
    naive["nvd_cwe_from"] = naive["published"].where(naive["cwe_nvd"].notna())
    has_data = naive[["nvd_cvss3_from", "nvd_cvss2_from", "nvd_cpe_from", "nvd_cwe_from"]].notna().any(axis=1)
    naive["nvd_analysed_from"] = naive["published"].where(has_data)
    return naive


def feature_differences(naive_frame, honest_frame):
    """Share of all rows / of positive rows where the naive features differ."""
    naive = naive_frame.set_index("cve_id")
    honest = honest_frame.set_index("cve_id")
    positives = honest["label"] == 1
    result = {}
    for column in ("cvss3_source", "vendor", "nvd_analysed"):
        differs = honest[column] != naive.loc[honest.index, column]
        result[column] = {"all_rows": round(float(differs.mean()), 4), "positives": round(float(differs[positives].mean()), 4)}
    return result


def run_leakage_experiment(config):
    tables = load_interim_tables(config)
    manifest = load_manifest(config)
    raw_dir = project_path(config, "raw")
    static = naive_static(prepare_static_features(tables, config))
    rate, seed = config["study"]["negative_sample_rate"], config["project"]["random_seed"]
    summary = load_json(artifact_dir(config, "models") / "training_summary.json")
    model_type = summary["selected_model"]
    params = summary["best"][model_type]["params"]

    train = pd.concat([sample_negatives(build_cutoff(c, static, tables, raw_dir, manifest, config), rate, seed + c.toordinal())
                       for c in split_cutoffs(config, "train")], ignore_index=True)
    naive_model = fit_pipeline(make_pipeline(model_type, params, config), train, config)
    honest_model = load_model(config, model_type)

    labels, naive_scores, honest_scores, differences = [], [], [], {}
    for cutoff, path in zip(split_cutoffs(config, "test"), test_cutoff_files(config)):
        naive_frame = build_cutoff(cutoff, static, tables, raw_dir, manifest, config)
        honest_frame = pd.read_parquet(path)
        differences[f"{cutoff:%Y-%m-%d}"] = feature_differences(naive_frame, honest_frame)
        labels.append(naive_frame["label"].to_numpy())
        naive_scores.append(predict_probability(naive_model, naive_frame, config))
        honest_scores.append(predict_probability(honest_model, honest_frame, config))
    labels = np.concatenate(labels)
    naive_scores, honest_scores = np.concatenate(naive_scores), np.concatenate(honest_scores)
    result = {
        "model": {"type": model_type, "params": params},
        "naive_pipeline_test": {"pr_auc": safe_pr_auc(labels, naive_scores), "roc_auc": safe_roc_auc(labels, naive_scores)},
        "time_gated_pipeline_test": {"pr_auc": safe_pr_auc(labels, honest_scores), "roc_auc": safe_roc_auc(labels, honest_scores)},
        "share_of_rows_with_different_features": differences,
        "note": "Same model configuration, same test CVEs and labels. The naive pipeline uses today's NVD snapshot "
                "for every field, so its numbers (higher or lower) could not have been achieved on the cutoff dates.",
    }
    save_json(result, artifact_dir(config, "evaluation") / "leakage_experiment.json")
    log.info("Naive (leaky) pipeline test PR-AUC %.4f ROC-AUC %.3f | time-gated pipeline PR-AUC %.4f ROC-AUC %.3f",
             result["naive_pipeline_test"]["pr_auc"], result["naive_pipeline_test"]["roc_auc"],
             result["time_gated_pipeline_test"]["pr_auc"], result["time_gated_pipeline_test"]["roc_auc"])
    return result


def main():
    setup_logging()
    run_leakage_experiment(load_config())


if __name__ == "__main__":
    main()
