"""Page 3 - Explainability: which features the model relies on overall (global SHAP),
and why it scored one particular CVE the way it did (local SHAP)."""

import pandas as pd
import streamlit as st

from app.components import charts, data, ui

ui.page_header("Explainability", "SHAP explanations of the selected model: global importance and single predictions.",
               "model")

ui.note("<b>Attribution is not causation.</b> A SHAP value says how much a feature moved the <i>model's</i> score for a CVE. "
        "It does not prove that the feature causes exploitation, and it does not explain why an attack happened. "
        "Feature importance (how much the model uses a feature overall) is also different from attribution for one "
        "prediction.", "warn")

info_json = data.read_json("explainability/explainer_info.json")
importance = data.read_table("explainability/global_importance_by_feature.csv")
sample = data.read_table("explainability/shap_sample.parquet")
stability = data.read_json("explainability/stability.json")
if info_json is None or importance is None:
    ui.empty_state("No explanations yet", "SHAP values have not been computed.", "python -m src.services.pipeline --only explain")
    st.stop()

st.caption(f"Model: {info_json['model_type']} · explained output: {info_json['explained_output']} · "
           f"test sample: {info_json['sample_rows']:,} CVEs incl. {info_json['sample_positives']} later added to KEV · "
           f"additivity check error {info_json['max_additivity_error']:.1e}")

tab_global, tab_local, tab_stability = st.tabs(["Global importance", "Single prediction", "Stability"])

with tab_global:
    left, right = st.columns([2, 3])
    with left:
        st.markdown("**Mean |SHAP| per original feature** (one-hot columns summed)")
        top = importance.head(15)
        charts.show(charts.grouped_metric_bars(top, "feature", "mean_abs_shap", "Mean |SHAP| (log-odds)"))
    with right:
        st.markdown("**SHAP summary** - each dot is one CVE; right of zero = pushed the score up")
        if sample is not None:
            charts.show(charts.shap_summary_chart(sample))
        else:
            figure = data.artifact_path("figures/shap_summary.png")
            if figure.exists():
                st.image(str(figure))
    with st.expander("Table view of global importance"):
        st.dataframe(importance, hide_index=True, width="stretch",
                     column_config={"mean_abs_shap": st.column_config.NumberColumn("Mean |SHAP|", format="%.4f"),
                                    "mean_abs_shap_positives": st.column_config.NumberColumn("Mean |SHAP| (positives)",
                                                                                            format="%.4f")})
    st.markdown(
        "**Reading this:** the largest contributors are the EPSS score, the CVE's age, and how often the same CNA, product "
        "and vendor appeared in KEV before the cutoff. CVSS scores matter much less. That matches the baseline results: "
        "CVSS alone ranks future KEV additions poorly.")

with tab_local:
    name, info = ui.current_scoring_date()
    explanations = data.risk_table(name, "cve_explanations")
    cves = data.risk_table(name, "cves")
    if explanations is None or explanations.empty or cves is None:
        ui.empty_state("No per-CVE explanations for this date", "Run: python -m src.services.pipeline --only predict")
    else:
        explained = cves[cves["cve_id"].isin(explanations["cve_id"])].sort_values("model_probability", ascending=False)
        options = explained["cve_id"].tolist()
        labels = {row.cve_id: f"{row.cve_id} - p={row.model_probability:.4f} (rank {int(row.rank_among_eligible):,})"
                  for row in explained.itertuples()}
        chosen = st.selectbox(f"CVE (top predictions and CVEs open on assets, scoring date {info['date']})", options,
                              format_func=labels.get)
        facts = explained.set_index("cve_id").loc[chosen]
        cols = st.columns(5)
        cols[0].metric("Probability (90 days)", f"{facts['model_probability']:.4f}",
                       help="Calibrated probability that CISA adds this CVE to KEV within 90 days")
        cols[1].metric("Rank among eligible CVEs", f"{int(facts['rank_among_eligible']):,}")
        cols[2].metric("EPSS", "n/a" if pd.isna(facts["epss_score"]) else f"{facts['epss_score']:.4f}")
        cols[3].metric("CVSS v3", "n/a" if pd.isna(facts["cvss3_base"]) else f"{facts['cvss3_base']:.1f}")
        cols[4].metric("Published", str(pd.Timestamp(facts["published"]).date()))
        if info.get("outcome_known") and not pd.isna(facts.get("label")):
            outcome = "was" if facts["label"] == 1 else "was not"
            st.caption(f"Real outcome: this CVE {outcome} added to KEV within 90 days after {info['date']}.")
        rows = explanations[explanations["cve_id"] == chosen]
        charts.show(charts.local_explanation_chart(rows))
        st.markdown("**In plain language**")
        for text in rows.sort_values("position")["explanation"]:
            st.markdown(f"- {text}")
        st.caption(f"Vendor (NVD): {facts['vendor']} · CNA: {facts['cna']} · "
                   f"[NVD record](https://nvd.nist.gov/vuln/detail/{chosen})")

with tab_stability:
    if stability:
        cols = st.columns(3)
        cols[0].metric("Mean rank correlation between test cutoffs", f"{stability['mean_pairwise_spearman']:.3f}",
                       help="Spearman correlation of the global feature ranking, averaged over all pairs of test cutoffs")
        cols[1].metric("Lowest pairwise correlation", f"{stability['min_pairwise_spearman']:.3f}")
        cols[2].metric("Mean top-10 overlap", ui.fmt_pct(stability["mean_top10_overlap"], 0))
        st.caption("The same model is explained on each quarter's test CVEs separately. High agreement means the global "
                   "explanation does not depend on which quarter is examined; it does not show that the features are "
                   "causal or that the model is correct.")
        st.dataframe(pd.DataFrame(stability["top_features_by_cutoff"]), width="stretch")
    else:
        st.info("Stability results are not available.")
