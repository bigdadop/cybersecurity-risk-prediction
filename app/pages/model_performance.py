"""Page 4 - Model Performance: the one-time evaluation on the held-out test period,
compared with the CVSS and EPSS baselines, plus calibration, regression and experiments."""

import pandas as pd
import streamlit as st

from app.components import charts, data, ui

ui.page_header("Model Performance", "Results of the single evaluation on the held-out test period (later than all training data).",
               "real", "model")

evaluation = data.read_json("evaluation/evaluation_summary.json")
if evaluation is None:
    ui.empty_state("Not evaluated yet", "No experiment has been run, so no performance figures are shown here. "
                   "(This page never shows placeholder numbers.)", "python -m src.services.pipeline --only evaluate")
    st.stop()

summary = data.read_table("evaluation/metrics_summary.csv")
per_cutoff = data.read_table("evaluation/metrics_per_cutoff.csv")
curves = data.read_json("evaluation/curves.json")
calibration = data.read_json("evaluation/calibration.json")
confusion = data.read_json("evaluation/confusion.json")
regression = data.read_json("evaluation/regression_metrics.json")
training = data.read_json("models/training_summary.json") or {}
config = data.read_config()
rows = {row["method"]: row for row in evaluation["metrics"]}

test_cutoffs = evaluation["test_cutoffs"]
st.markdown(f"**Test period:** {len(test_cutoffs)} quarterly cutoffs from {test_cutoffs[0]} to {test_cutoffs[-1]} · "
            f"**{evaluation['test_rows']:,}** CVE-quarters · **{evaluation['test_positives']}** added to KEV within 90 days "
            f"(prevalence {evaluation['prevalence']:.5f}, so accuracy would be meaningless: predicting 'never' is "
            f"{100 * (1 - evaluation['prevalence']):.2f}% accurate).")
ui.note("Task: rank the CVEs that are not yet in CISA KEV by how likely they are to be added within the next 90 days, "
        "using only information published before the cutoff. The label is evidence of exploitation in the wild, "
        "not proof that any organisation was attacked.")

# Comparison table ---------------------------------------------------------------------
names = {"cvss_ranking": "CVSS ranking (baseline)", "epss_ranking": "EPSS ranking (baseline)",
         "logistic_regression": "Logistic regression", "random_forest": "Random forest", "xgboost": "XGBoost (uncalibrated)",
         "selected_calibrated": "Selected: XGBoost (calibrated)"}
table = []
for method, label in names.items():
    row = rows.get(method)
    if row:
        table.append({"method": label, "PR-AUC": row["pr_auc"],
                      "PR-AUC 95% interval": f"{row['pr_auc_ci95'][0]:.4f} - {row['pr_auc_ci95'][1]:.4f}",
                      "ROC-AUC": row["roc_auc"], "ROC-AUC 95% interval": f"{row['roc_auc_ci95'][0]:.3f} - {row['roc_auc_ci95'][1]:.3f}",
                      "Precision@10": row["mean_precision_at_10"], "Precision@100": row["mean_precision_at_100"],
                      "Recall@500": row["recall_at_500"], "Brier": row["brier"]})
st.subheader("Comparison on the same test CVEs")
st.dataframe(pd.DataFrame(table), hide_index=True, width="stretch",
             column_config={c: st.column_config.NumberColumn(c, format="%.4f") for c in
                            ["PR-AUC", "Precision@10", "Precision@100", "Recall@500"]}
             | {"ROC-AUC": st.column_config.NumberColumn("ROC-AUC", format="%.3f"),
                "Brier": st.column_config.NumberColumn("Brier", format="%.2e")})
st.caption("Intervals: paired bootstrap over the positive cases (negatives held fixed, "
           f"{evaluation['bootstrap_samples']} resamples). They show uncertainty from the small number of positives; "
           "they are not a formal significance test and ignore correlation between quarters. "
           "Precision@k = mean over cutoffs; recall@k = all hits / all positives.")
comparisons = evaluation.get("paired_comparisons", {})
if comparisons:
    epss = comparisons["selected_minus_epss_ranking_pr_auc"]
    cvss = comparisons["selected_minus_cvss_ranking_pr_auc"]
    st.markdown(f"Selected model minus EPSS, PR-AUC: {epss['ci95'][0]:+.4f} to {epss['ci95'][1]:+.4f} · "
                f"minus CVSS: {cvss['ci95'][0]:+.4f} to {cvss['ci95'][1]:+.4f} (95% bootstrap intervals).")

summary_rows = {row["method"]: row for row in evaluation["metrics"]}
tabs = st.tabs(["Ranking curves", "Precision@k", "Over time", "Calibration", "Alerts", "Impact regression", "Experiments"])

with tabs[0]:
    left, right = st.columns(2)
    with left:
        st.markdown("**Precision-recall** (pooled over test cutoffs)")
        charts.show(charts.method_curves(curves, "pr", summary_rows, evaluation["prevalence"]))
    with right:
        st.markdown("**ROC**")
        charts.show(charts.method_curves(curves, "roc", summary_rows))
    st.caption("Precision uses a log scale because the base rate is about 1 in 10,000.")

with tabs[1]:
    k_values = config.get("study", {}).get("k_values", [10, 25, 50, 100, 250, 500])
    charts.show(charts.precision_at_k_chart(summary_rows, k_values))
    st.markdown("At the very top (k = 10, 25) **EPSS is more precise than the model**; from k = 50 onwards the models "
                "find more future KEV additions. k values were fixed before the experiment.")
    with st.expander("Table view"):
        cols = ["method"] + [f"mean_precision_at_{k}" for k in k_values] + [f"recall_at_{k}" for k in k_values]
        st.dataframe(summary[summary["method"].isin(names)][cols], hide_index=True, width="stretch")

with tabs[2]:
    charts.show(charts.per_cutoff_chart(per_cutoff, "pr_auc"))
    st.markdown("Performance changes a lot from quarter to quarter (each quarter has only 22-37 positives). "
                "EPSS beats the selected model at two of the seven cutoffs.")
    with st.expander("Table view"):
        st.dataframe(per_cutoff[per_cutoff["method"].isin(names)][["cutoff", "method", "eligible_cves", "positives",
                                                                   "pr_auc", "roc_auc", "precision_at_100", "recall_at_100"]],
                     hide_index=True, width="stretch")

with tabs[3]:
    if calibration:
        charts.show(charts.calibration_chart(calibration))
        ratio = calibration["calibrated"]["mean_predicted"] / calibration["observed_positive_rate"]
        st.markdown(
            f"Calibration (Platt scaling on the log-odds, fitted on 2024 validation data) barely changed the model "
            f"(slope {training.get('calibration', {}).get('slope', float('nan')):.3f}). On the test period the average "
            f"predicted probability is **{ratio:.1f}x the observed rate**: the probabilities are too high for 2025-2026 and "
            "too spread out (low bins under-predicted, the top bin over-predicted). Treat them as relative scores.")
        with st.expander("Table view"):
            st.dataframe(pd.DataFrame(calibration["calibrated"]["bins"]), hide_index=True, width="stretch")

with tabs[4]:
    if confusion:
        budget = confusion["alert_budget_per_cutoff"]
        st.markdown(f"**If a team reviewed the top {budget} CVEs every quarter** (7 quarters, {7 * budget} reviews):")
        alert_rows = [{"method": names.get(m, m), "found (TP)": c["tp"], "reviewed but not listed (FP)": c["fp"],
                       "missed (FN)": c["fn"], "precision": c["tp"] / max(1, c["tp"] + c["fp"]),
                       "recall": c["tp"] / max(1, c["tp"] + c["fn"])}
                      for m, c in confusion["by_method"].items() if m in names]
        st.dataframe(pd.DataFrame(alert_rows), hide_index=True, width="stretch",
                     column_config={"precision": st.column_config.NumberColumn(format="%.3f"),
                                    "recall": st.column_config.NumberColumn(format="%.3f")})
        threshold = confusion["selected_at_validation_f1_threshold"]
        st.markdown(f"Threshold chosen on validation (best F1, p ≥ {threshold['threshold']:.4f}): "
                    f"TP {threshold['tp']}, FP {threshold['fp']:,}, FN {threshold['fn']}, TN {threshold['tn']:,}.")
        st.caption("False positives cost analyst time; false negatives are missed vulnerabilities that were later "
                   "known-exploited. With rare events, both numbers matter more than accuracy.")

with tabs[5]:
    if regression:
        st.markdown(f"**Target:** NVD's CVSS v3.x impact sub-score (0-6) · **inputs:** description text + CNA · "
                    f"**test:** CVEs published {regression['splits']['test']['first']} onwards "
                    f"({regression['splits']['test']['rows']:,} CVEs) · selected on validation: "
                    f"**{regression['selected_model']}**")
        reg_rows = [{"model": m, "test RMSE": v["test"]["rmse"], "test MAE": v["test"]["mae"], "test R²": v["test"]["r2"],
                     "validation RMSE": v["validation"]["rmse"]} for m, v in regression["models"].items()]
        st.dataframe(pd.DataFrame(reg_rows), hide_index=True, width="stretch",
                     column_config={c: st.column_config.NumberColumn(format="%.3f")
                                    for c in ["test RMSE", "test MAE", "test R²", "validation RMSE"]})
        charts.show(charts.regression_chart(regression["test_predicted_by_actual"]))
        st.caption("This estimates technical severity from text, used only when a CVE has no CVSS v3.x score on the "
                   "scoring date. It is not the business impact of a real incident; estimates shrink toward the "
                   "average (large and small impacts are under- and over-estimated).")
    else:
        st.info("The regression has not been run.")

with tabs[6]:
    st.markdown("**Feature-group ablations and sensitivity** (same test CVEs; each variant trained on the training split)")
    experiment_names = {"selected_calibrated": "Selected model (all features)", "ablation_without_epss": "Without EPSS",
                        "ablation_without_threat_history": "Without KEV history features",
                        "ablation_without_exploit_db": "Without Exploit-DB",
                        "refit_train_validation": "Re-trained on train + validation (more recent data)",
                        "sensitivity_without_kev_buildout": "Without the 2022 KEV build-out quarters"}
    experiment_rows = [{"variant": label, "PR-AUC": rows[m]["pr_auc"], "ROC-AUC": rows[m]["roc_auc"],
                        "Precision@100": rows[m]["mean_precision_at_100"], "Recall@500": rows[m]["recall_at_500"]}
                       for m, label in experiment_names.items() if m in rows]
    st.dataframe(pd.DataFrame(experiment_rows), hide_index=True, width="stretch",
                 column_config={c: st.column_config.NumberColumn(format="%.4f") for c in ["PR-AUC", "Precision@100", "Recall@500"]}
                 | {"ROC-AUC": st.column_config.NumberColumn(format="%.3f")})
    st.caption("Removing EPSS hurts most; removing Exploit-DB does not hurt on the test period. Training on more recent "
               "data helps, which points to drift over time. These are single runs without intervals.")

    leakage = data.read_json("evaluation/leakage_experiment.json")
    if leakage:
        st.markdown("**Leakage experiment** - the same model trained and tested on naive features taken from today's "
                    "NVD snapshot (no 'known before the cutoff' rule)")
        st.markdown(f"Naive pipeline: PR-AUC {leakage['naive_pipeline_test']['pr_auc']:.4f}, ROC-AUC "
                    f"{leakage['naive_pipeline_test']['roc_auc']:.3f} · time-gated pipeline: PR-AUC "
                    f"{leakage['time_gated_pipeline_test']['pr_auc']:.4f}, ROC-AUC {leakage['time_gated_pipeline_test']['roc_auc']:.3f}.")
        st.caption("Here the leak did not raise the scores: the form of the leak changed between the training years and "
                   "the test years. The naive numbers would still not have been achievable on the cutoff dates.")

    asset_check = data.read_json("evaluation/asset_semisynthetic_check.json")
    if asset_check:
        st.markdown("**Asset-level check (semi-synthetic)** - real KEV outcomes, simulated assets")
        st.dataframe(pd.DataFrame(asset_check["methods"]).T.rename_axis("asset ranking").reset_index(), hide_index=True,
                     width="stretch")
        st.caption(f"{asset_check['asset_quarters']:,} asset-quarters, {asset_check['asset_quarters_hit']} with a newly "
                   f"listed open CVE, caused by only {asset_check['distinct_cves_causing_hits']} distinct CVEs. Too few to "
                   "draw conclusions; it checks that the aggregation behaves sensibly, not real-world accuracy.")

    agreement = data.read_table("evaluation/ranking_agreement.csv")
    if agreement is not None:
        mean = agreement.groupby("compared_with")[["spearman_correlation", "top100_overlap"]].mean()
        st.markdown(f"**Do the rankings differ?** Rank correlation with CVSS {mean.loc['cvss_ranking', 'spearman_correlation']:.2f}, "
                    f"with EPSS {mean.loc['epss_ranking', 'spearman_correlation']:.2f}; the model's top 100 shares on average "
                    f"{mean.loc['cvss_ranking', 'top100_overlap']:.0f} CVEs with the CVSS top 100 and "
                    f"{mean.loc['epss_ranking', 'top100_overlap']:.1f} with the EPSS top 100.")
