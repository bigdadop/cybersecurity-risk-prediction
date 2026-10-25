"""Page 1 - Overview: what was scored, how risk is distributed, the top assets and
the current status of the model."""

import streamlit as st

from app.components import charts, data, ui

ui.page_header("Overview", "Asset risk on the selected scoring date, and the status of the model behind it.",
               "real", "synthetic", "model")

name, info = ui.current_scoring_date()
if name is None:
    ui.empty_state("No asset scores yet", "Run the pipeline to download the data, train the models and score the assets.",
                   "python -m src.services.pipeline")
    st.stop()

assets = data.risk_table(name, "assets")
vulns = data.risk_table(name, "asset_vulnerabilities")
config = data.read_config()
training = data.read_json("models/training_summary.json") or {}
evaluation = data.read_json("evaluation/evaluation_summary.json")
if assets is None or assets.empty:
    ui.empty_state("No assets scored for this date", "Run: python -m src.services.pipeline --only predict")
    st.stop()

ui.note("The <b>vulnerabilities and every model input are real public data</b> (NVD, CISA KEV, FIRST EPSS, Exploit-DB). "
        "The <b>assets are a simulated organisation</b>: which software each asset runs, its patching, exposure and "
        "criticality are synthetic, so asset-level numbers demonstrate the workflow rather than measure real-world "
        "accuracy.", "synthetic")
if info.get("outcome_known"):
    ui.note(f"Backtest date {info['date']}: the 90-day outcome is already known, so the explorer shows which open "
            "vulnerabilities CISA actually added to KEV afterwards.", "info")

# Headline numbers -------------------------------------------------------------
critical_high = int(assets["risk_category"].isin(["Critical", "High"]).sum())
with_kev = int((assets["known_exploited_open_cves"] > 0).sum())
tiles = st.columns(5)
tiles[0].metric("Assets", f"{len(assets):,}", help="Assets in the (synthetic) inventory on the scoring date.")
tiles[1].metric("Open vulnerabilities", f"{int(assets['open_cves'].sum()):,}",
                help="Open (asset, CVE) pairs: each open CVE counted once per asset it affects.")
tiles[2].metric("With a KEV-listed CVE", f"{with_kev:,}",
                help="Assets with at least one open vulnerability already in CISA's Known Exploited Vulnerabilities catalogue.")
tiles[3].metric("Critical or High", f"{critical_high:,}", help="Application-defined risk categories; see Data & Methodology.")
tiles[4].metric("CVEs scored", f"{info.get('eligible_cves_scored', 0):,}",
                help="Every published CVE not yet in KEV on the scoring date gets a model probability.")

# Distributions ------------------------------------------------------------------
left, right = st.columns([3, 2])
with left:
    st.subheader("Risk score distribution")
    charts.show(charts.risk_histogram(assets, config.get("risk_scoring", {}).get("categories", {})))
with right:
    st.subheader("Risk categories")
    counts = assets["risk_category"].value_counts()
    charts.show(charts.category_bars(counts))
    st.markdown(" · ".join(ui.category_label(c) + f" {int(counts.get(c, 0))}" for c in ["Critical", "High", "Medium", "Low"]),
                unsafe_allow_html=True)
    st.caption("Categories are bands on the 0-100 score chosen for this prototype, not an external standard.")

# Highest-priority assets ----------------------------------------------------------
st.subheader("Highest-priority assets")
top = assets.nsmallest(10, "rank").copy()
top["category"] = top["risk_category"].map(ui.category_text)
st.dataframe(
    top[["rank", "asset_id", "role", "segment", "internet_facing", "category", "risk_score", "likelihood", "impact",
         "primary_risk_drivers"]],
    hide_index=True, width="stretch",
    column_config={
        "rank": st.column_config.NumberColumn("Rank", width="small"),
        "asset_id": "Asset", "role": "Role", "segment": "Segment",
        "internet_facing": st.column_config.CheckboxColumn("Internet-facing"),
        "category": "Category",
        "risk_score": st.column_config.ProgressColumn("Risk score", min_value=0, max_value=100, format="%.1f"),
        "likelihood": st.column_config.NumberColumn("Likelihood", format="%.3f"),
        "impact": st.column_config.NumberColumn("Impact", format="%.3f"),
        "primary_risk_drivers": st.column_config.TextColumn("Primary risk drivers", width="large"),
    })
st.page_link("pages/asset_explorer.py", label="Explore every asset", icon=":material/arrow_forward:")

# Vulnerabilities and exposure -------------------------------------------------------
st.subheader("Open vulnerabilities and exposure")
left, right = st.columns(2)
with left:
    if vulns is not None and not vulns.empty:
        by_product = vulns.groupby("product")["cve_id"].nunique().sort_values(ascending=False).head(12)
        st.caption("Distinct open CVEs per product (top 12)")
        charts.show(charts.single_series_bars(list(by_product.index), list(by_product.values), "Distinct open CVEs",
                                              height=380, hover_suffix=" CVEs"))
    else:
        st.info("No open vulnerabilities on this date.")
with right:
    exposure = assets.groupby(["segment", "internet_facing"]).size().reset_index(name="assets")
    exposure["internet_facing"] = exposure["internet_facing"].map({True: "yes", False: "no"})
    st.caption("Assets by network segment and internet exposure (synthetic)")
    st.dataframe(exposure, hide_index=True, width="stretch",
                 column_config={"segment": "Segment", "internet_facing": "Internet-facing", "assets": "Assets"})
    if vulns is not None and not vulns.empty:
        sources = vulns["impact_source"].value_counts()
        st.caption("Where the technical impact of open vulnerabilities came from")
        st.dataframe(sources.rename_axis("impact source").reset_index(name="open (asset, CVE) pairs"), hide_index=True,
                     width="stretch")
        st.caption("cvss_nvd / cvss_cna = CVSS v3.x impact sub-score known on the date; estimated = regression model.")

# Model status --------------------------------------------------------------------------
st.subheader("Model status")
if evaluation:
    metrics = {row["method"]: row for row in evaluation["metrics"]}
    selected = metrics.get("selected_calibrated", {})
    epss = metrics.get("epss_ranking", {})
    cvss = metrics.get("cvss_ranking", {})
    cols = st.columns(4)
    model_names = {"xgboost": "XGBoost", "random_forest": "Random forest", "logistic_regression": "Logistic regression"}
    cols[0].metric("Selected model", model_names.get(training.get("selected_model"), "n/a"))
    cols[1].metric("Test PR-AUC", ui.fmt_num(selected.get("pr_auc")),
                   help=f"EPSS {ui.fmt_num(epss.get('pr_auc'))}, CVSS {ui.fmt_num(cvss.get('pr_auc'))}, random ≈ "
                        f"{evaluation['prevalence']:.5f}")
    cols[2].metric("Test ROC-AUC", ui.fmt_num(selected.get("roc_auc"), 3),
                   help=f"EPSS {ui.fmt_num(epss.get('roc_auc'), 3)}, CVSS {ui.fmt_num(cvss.get('roc_auc'), 3)}")
    cols[3].metric("Top-100 precision", ui.fmt_pct(selected.get("mean_precision_at_100")),
                   help="Share of the 100 highest-ranked CVEs per quarter that CISA added to KEV within 90 days.")
    st.markdown(
        f"Trained on {len(training.get('train_cutoffs', []))} quarterly cutoffs ({training.get('train_cutoffs', ['?'])[0]} to "
        f"{training.get('train_cutoffs', ['?'])[-1]}), model chosen and calibrated on 2024, evaluated once on "
        f"{len(evaluation['test_cutoffs'])} later cutoffs ({evaluation['test_cutoffs'][0]} to {evaluation['test_cutoffs'][-1]}) "
        f"with {evaluation['test_positives']} real KEV additions among {evaluation['test_rows']:,} CVE-quarters. "
        "The model ranks future KEV additions much better than CVSS or EPSS on these data, but precision stays low "
        "in absolute terms: most highly ranked CVEs are not added to KEV.")
    st.page_link("pages/model_performance.py", label="See the full evaluation", icon=":material/arrow_forward:")
else:
    ui.empty_state("Not evaluated yet", "The test evaluation has not been run, so no performance figures are shown.",
                   "python -m src.services.pipeline --only evaluate")
