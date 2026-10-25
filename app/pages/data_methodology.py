"""Page 5 - Data & Methodology: sources, coverage, features, label rule, splits,
leakage controls, models, the risk formula and the known limitations."""

import pandas as pd
import streamlit as st

from app.components import charts, data, ui

ui.page_header("Data & Methodology", "Where the data comes from, how the label is defined and what the system cannot show.",
               "real", "synthetic")

config = data.read_config()
manifest = data.read_raw_manifest()
quality = data.read_json("data_quality.json")
dictionary = data.read_table("data_dictionary.csv")
dataset = data.read_dataset_summary()
leakage = data.read_json("leakage_audit.json")
training = data.read_json("models/training_summary.json") or {}

tabs = st.tabs(["Data sources", "Coverage", "Features", "Label & splits", "Leakage controls", "Models & risk score",
                "Limitations"])

with tabs[0]:
    sources = [
        ("NVD CVE records (JSON 2.0 yearly feeds)", "https://nvd.nist.gov/vuln/data-feeds", "Real",
         "CVE dates, descriptions, CVSS scores, weaknesses (CWE), affected products (CPE). U.S. government data."),
        ("NVD CVE change history API (Initial Analysis)", "https://nvd.nist.gov/developers/vulnerabilities", "Real",
         "When NVD first analysed each CVE - used to apply the 'known before the cutoff' rule."),
        ("CISA Known Exploited Vulnerabilities (KEV)", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
         "Real", "dateAdded gives the label; earlier entries give the threat-history features."),
        ("FIRST EPSS daily scores", "https://www.first.org/epss/data_stats", "Real",
         "Exploit-prediction probability published each day (files from epss.empiricalsecurity.com)."),
        ("Exploit-DB exploit index (CSV only)", "https://gitlab.com/exploit-database/exploitdb", "Real",
         "Dates of public exploits per CVE. No exploit code is downloaded or used."),
        ("Asset inventory", "data/synthetic/", "Synthetic",
         "Simulated organisation of 240 assets: roles, software, patching, exposure, criticality, controls."),
    ]
    st.dataframe(pd.DataFrame(sources, columns=["source", "where", "type", "used for"]), hide_index=True, width="stretch",
                 column_config={"source": st.column_config.TextColumn("Source", width="medium"),
                                "where": st.column_config.TextColumn("Location", width="medium"),
                                "type": st.column_config.TextColumn("Type", width="small"),
                                "used for": st.column_config.TextColumn("Used for", width="large")})
    if manifest:
        kev = manifest["sources"].get("kev", {})
        st.markdown(f"**Snapshot:** downloaded {manifest['snapshot_date']} · KEV catalogue {kev.get('catalog_version')} "
                    f"({kev.get('count')} entries) · {len(manifest['sources'].get('epss', {}).get('files', {}))} EPSS daily files · "
                    f"{len(manifest['sources'].get('nvd_feeds', {}))} NVD yearly feeds. Checksums are in data/raw/manifest.json.")
    st.markdown("**Not used:** CICIDS2017 network-traffic data. Its rows are network flows from a 2017 lab capture, "
                "not vulnerabilities or assets, so joining it to CVE records would pretend they describe the same "
                "observations (see reports/data_feasibility.md).")

with tabs[1]:
    if quality:
        cols = st.columns(4)
        cols[0].metric("CVEs (not rejected)", f"{quality['cve_count']:,}")
        cols[1].metric("KEV entries", f"{quality['kev_count']:,}")
        cols[2].metric("CVEs with a public exploit", f"{quality['exploitdb_cves']:,}")
        cols[3].metric("Published", f"{quality['published_range'][0][:4]}-{quality['published_range'][1][:4]}")
        charts.show(charts.coverage_chart(quality["coverage_percent"]))
        st.caption("Coverage in today's snapshot. The model only sees what was known before each cutoff, which is less.")
        with st.expander("Table view"):
            st.dataframe(pd.Series(quality["coverage_percent"], name="% of CVEs").rename_axis("field").reset_index(),
                         hide_index=True, width="stretch")
    else:
        st.info("Run the validate stage to produce the data-quality report.")

with tabs[2]:
    if dictionary is not None:
        st.dataframe(dictionary, hide_index=True, width="stretch", height=520)
        st.caption("Generated from the code's own feature lists (src/data/data_dictionary.py).")
    else:
        st.info("Run: python -m src.services.pipeline --only dictionary")

with tabs[3]:
    horizon = config.get("study", {}).get("horizon_days", 90)
    st.markdown(f"""
**Observation unit:** one CVE on one cutoff date *T* (quarterly: 1 Jan, 1 Apr, 1 Jul, 1 Oct).

**Eligible:** published before *T*, not rejected, not already in KEV before *T*.

**Label:** 1 if CISA added the CVE to KEV on a day in [*T*, *T* + {horizon} days), else 0.

**Features:** only information dated before *T* (see *Leakage controls*).
""")
    if dataset:
        frame = pd.DataFrame(dataset["cutoffs"])
        charts.show(charts.positives_chart(dataset["cutoffs"]))
        periods = frame.groupby("split").agg(first=("cutoff", "min"), last=("cutoff", "max"), cutoffs=("cutoff", "size"),
                                             eligible_cves=("eligible_cves", "sum"), positives=("positives", "sum"))
        st.dataframe(periods.loc[["train", "validation", "test"]].reset_index(), hide_index=True, width="stretch")
        st.caption(f"Train negatives are randomly down-sampled to {dataset['negative_sample_rate']:.0%} with weight "
                   f"{1 / dataset['negative_sample_rate']:.0f} (memory); validation and test keep every CVE. Each split's last "
                   f"label window ends before the next split starts. KEV data complete until {dataset['kev_complete_until']}.")
        with st.expander("Per-cutoff table"):
            st.dataframe(frame, hide_index=True, width="stretch")

with tabs[4]:
    st.markdown("""
- **Time-gated NVD data.** NVD's CVSS v3 score is used only if NVD's first analysis, dated before the cutoff, added it.
  NVD v2 scores, CWE and products are used from the first analysis date (CVEs published before 2016: from publication).
  The CNA's own CVSS score and CWE count from publication.
- **Fields copied from KEV are never features** (NVD records of KEV CVEs contain `cisaExploitAdd` and similar).
- **EPSS** is taken from the file published the day before the cutoff; **Exploit-DB** exploits count from the later of
  their published/added dates; **threat-history counts** only use KEV entries added before the cutoff.
- **Chronological splits** with non-overlapping 90-day label windows; preprocessing is fitted on training rows only;
  negative down-sampling is applied to training data only.
- An automated test changes everything dated on or after the cutoff and checks that the features stay identical.
""")
    if leakage:
        re = leakage["reanalysis_v3_old_cves"]
        after = leakage["analysis_after_kev_listing"]
        st.markdown(f"**Why this matters (measured on this data):** among CVEs published before 2016, "
                    f"**{re['kev_share_with_later_v3']:.0%}** of the KEV-listed ones have an NVD CVSS v3 score that NVD "
                    f"added later, against **{re['non_kev_share_with_later_v3']:.1%}** of the others. And "
                    f"{after['analysed_after_listing']} of {after['kev_cves_with_analysis_event']} KEV CVEs were first "
                    "analysed by NVD only after CISA listed them. Using today's snapshot naively would hand the model "
                    "information from the future.")
        st.dataframe(pd.Series(after["share_by_listing_year"], name="share analysed after KEV listing")
                     .rename_axis("KEV listing year").reset_index(), hide_index=True)

with tabs[5]:
    st.markdown(f"""
**Likelihood models** (same features, rows, weights and preprocessing): logistic regression (baseline), random forest,
XGBoost. Small grids; the model type with the best **validation** PR-AUC is selected
(**{training.get('selected_model', 'n/a')}**), then calibrated on validation (Platt scaling on the log-odds).
**Baselines:** CVSS score ranking and EPSS ranking. **Impact model:** regression of NVD's CVSS v3.x impact sub-score
on description text + CNA (Ridge and XGBoost; selected on validation).
""")
    st.markdown("**Asset risk score** (application-defined, configurable in `config/project_config.yaml`):")
    st.latex(r"L = x \cdot \Big(1 - \prod_i (1 - p_i)\Big), \qquad I = c \cdot \bar t, \qquad \text{risk} = 100 \cdot L \cdot I")
    scoring = config.get("risk_scoring", {})
    st.markdown(f"""
- *p<sub>i</sub>*: calibrated probability that open CVE *i* is added to KEV within 90 days (1.0 if already in KEV)
- *x*: exposure factor (assumption) - internet-facing {scoring.get('exposure_factor', {}).get('internet_facing')},
  internal {scoring.get('exposure_factor', {}).get('internal')}
- *t̄*: technical impact (CVSS v3.x impact sub-score / 6, or the regression estimate), combined as
  **{scoring.get('impact_aggregation')}**
- *c*: criticality weight by business tier {scoring.get('criticality_weight')}
- Categories (lower bounds): {scoring.get('categories')} - chosen for this prototype, not an industry standard
""", unsafe_allow_html=True)
    st.caption("The product of independent probabilities is a simplification: vulnerabilities on one asset are not "
               "independent, and the exposure and criticality values are assumptions, not measurements.")

with tabs[6]:
    st.markdown("""
- **No real asset outcomes.** There is no public dataset linking organisations' assets to incidents, so the asset
  level runs on a synthetic inventory. Asset rankings demonstrate the workflow; they are not validated predictions.
- **The label is a proxy.** KEV listing = public evidence of exploitation somewhere. KEV is incomplete and US-focused
  (needs a CVE and remediation guidance); a 0 is not proof of "never exploited".
- **Low absolute precision.** About 1 in 10,000 eligible CVEs is added to KEV per quarter; even the best model's top 100
  contains only about 2 of them on average. It helps ordering, it does not identify exploited CVEs reliably.
- **Drift.** The KEV build-out in 2022, NVD's 2024 backlog, a flood of Linux-kernel CVEs and EPSS model changes make the
  data change over time; probabilities were about 3x too high in the test period.
- **Residual leakage risks.** CVSS values or descriptions edited after the cutoff cannot be fully reconstructed.
- **Few positives.** 22-37 positives per test quarter: metrics vary a lot between quarters; intervals are wide.
- **Decision support only.** Scores should inform analysts' prioritisation, not replace their judgement; nothing is
  remediated automatically.
""")
