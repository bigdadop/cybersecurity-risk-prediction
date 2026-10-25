"""Page 2 - Asset Risk Explorer: search, filter, sort and export the ranked assets,
then inspect one asset's score breakdown, open vulnerabilities and suggested actions."""

import pandas as pd
import streamlit as st

from app.components import charts, data, ui

ui.page_header("Asset Risk Explorer", "Every asset ranked from highest to lowest estimated risk. Select a row to inspect it.",
               "synthetic", "model")

name, info = ui.current_scoring_date()
if name is None:
    ui.empty_state("No asset scores yet", "Run the pipeline first.", "python -m src.services.pipeline")
    st.stop()
assets = data.risk_table(name, "assets")
vulns = data.risk_table(name, "asset_vulnerabilities")
explanations = data.risk_table(name, "cve_explanations")
if assets is None or assets.empty:
    ui.empty_state("No assets scored for this date", "Run: python -m src.services.pipeline --only predict")
    st.stop()
if vulns is None:
    vulns = pd.DataFrame(columns=["asset_id", "cve_id", "product", "probability", "technical_impact", "known_exploited"])

# Filters (one row, above everything they affect) ------------------------------------
f1, f2, f3, f4, f5 = st.columns([1.3, 1.3, 1.3, 1, 1.6])
categories = f1.multiselect("Risk category", ["Critical", "High", "Medium", "Low"], placeholder="All")
roles = f2.multiselect("Role", sorted(assets["role"].unique()), placeholder="All")
segments = f3.multiselect("Segment", sorted(assets["segment"].unique()), placeholder="All")
exposure = f4.selectbox("Internet-facing", ["All", "Yes", "No"])
search = f5.text_input("Search asset or CVE", placeholder="e.g. VPN-003 or CVE-2024-3400").strip()

view = assets.copy()
if categories:
    view = view[view["risk_category"].isin(categories)]
if roles:
    view = view[view["role"].isin(roles)]
if segments:
    view = view[view["segment"].isin(segments)]
if exposure != "All":
    view = view[view["internet_facing"] == (exposure == "Yes")]
if search:
    with_cve = set(vulns.loc[vulns["cve_id"].str.contains(search, case=False, regex=False), "asset_id"])
    view = view[view["asset_id"].str.contains(search, case=False, regex=False) | view["asset_id"].isin(with_cve)]

view["category"] = view["risk_category"].map(ui.category_text)
columns = ["rank", "asset_id", "role", "segment", "internet_facing", "criticality", "open_cves",
           "known_exploited_open_cves", "likelihood", "impact", "risk_score", "category", "primary_risk_drivers"]
if info.get("outcome_known") and "new_kev_listings_within_horizon" in view.columns:
    columns.insert(-1, "new_kev_listings_within_horizon")

st.caption(f"{len(view)} of {len(assets)} assets shown · scoring date {info['date']}")
selection = st.dataframe(
    view[columns], hide_index=True, width="stretch", height=420, on_select="rerun", selection_mode="single-row",
    key=f"asset_table_{name}",
    column_config={
        "rank": st.column_config.NumberColumn("Rank", width="small"),
        "asset_id": "Asset", "role": "Role", "segment": "Segment",
        "internet_facing": st.column_config.CheckboxColumn("Internet-facing"),
        "criticality": st.column_config.NumberColumn("Criticality (1-4)", width="small"),
        "open_cves": st.column_config.NumberColumn("Open CVEs"),
        "known_exploited_open_cves": st.column_config.NumberColumn("Open in KEV", help="Open CVEs already in CISA KEV"),
        "likelihood": st.column_config.NumberColumn("Likelihood", format="%.3f",
                                                    help="Exposure factor x P(at least one open CVE is in KEV within 90 days)"),
        "impact": st.column_config.NumberColumn("Impact", format="%.3f", help="Criticality weight x technical impact"),
        "risk_score": st.column_config.ProgressColumn("Risk score", min_value=0, max_value=100, format="%.1f"),
        "category": "Category",
        "new_kev_listings_within_horizon": st.column_config.NumberColumn(
            "Listed in KEV later", help="Open CVEs CISA added to KEV within 90 days after the scoring date (real outcome)"),
        "primary_risk_drivers": st.column_config.TextColumn("Primary risk drivers", width="large"),
    })
st.download_button("Download the ranked list (CSV)", view.drop(columns=["category"]).to_csv(index=False).encode("utf-8"),
                   file_name=f"asset_risk_ranking_{info['date']}.csv", mime="text/csv", icon=":material/download:")

if view.empty:
    st.info("No assets match these filters.")
    st.stop()

# Selected asset -------------------------------------------------------------------------
rows = selection.selection.rows if selection and selection.selection else []
asset = view.iloc[rows[0]] if rows else view.iloc[0]
st.divider()
st.subheader(f"{asset['asset_id']} · {asset['role'].replace('_', ' ')}")
st.markdown(f"{ui.category_label(asset['risk_category'])} · rank {int(asset['rank'])} of {len(assets)} · "
            f"risk score **{asset['risk_score']:.1f}**", unsafe_allow_html=True)
if not rows:
    st.caption("Showing the highest-ranked asset in the table. Click a row to inspect another one.")

left, right = st.columns([2, 3])
with left:
    st.markdown("**Asset attributes (synthetic)**")
    attributes = pd.DataFrame({"attribute": ["Segment", "Internet-facing", "Business criticality (1-4)", "Open ports",
                                             "Patch maturity", "EDR installed", "MFA on remote access",
                                             "Admin interface exposed", "Deployed"],
                               "value": [asset["segment"], "yes" if asset["internet_facing"] else "no",
                                         str(asset["criticality"]), asset["open_ports"], asset["patch_maturity"],
                                         asset["edr_installed"], asset["mfa_enforced"], asset["admin_interface_exposed"],
                                         str(pd.Timestamp(asset["deployed_date"]).date())]})
    st.dataframe(attributes, hide_index=True, width="stretch")
with right:
    st.markdown("**How the score is built**")
    breakdown = pd.DataFrame({
        "component": ["P(at least one open CVE in KEV within 90 days)", "x Exposure factor (assumption)",
                      "= Likelihood L", "Technical impact (0-1)", "x Criticality weight", "= Impact I",
                      "Risk score = 100 x L x I"],
        "value": [asset["vulnerability_likelihood"], asset["exposure_factor"], asset["likelihood"],
                  asset["technical_impact"], asset["criticality_weight"], asset["impact"], asset["risk_score"]]})
    st.dataframe(breakdown, hide_index=True, width="stretch",
                 column_config={"value": st.column_config.NumberColumn("Value", format="%.3f")})
    st.caption("Open CVEs already in KEV count as probability 1. The exposure factor and criticality weights are "
               "configurable assumptions (config/project_config.yaml), not learned from data.")

st.markdown("**Suggested review actions** (simple, transparent rules; nothing is changed automatically)")
for action in str(asset["suggested_actions"]).split(" | "):
    st.markdown(f"- {action}")

asset_vulns = vulns[vulns["asset_id"] == asset["asset_id"]].copy()
st.markdown(f"**Open vulnerabilities on this asset ({len(asset_vulns)})** - sorted by contribution "
            "(probability x technical impact)")
if asset_vulns.empty:
    st.info("No open vulnerabilities on the scoring date.")
else:
    asset_vulns["contribution"] = asset_vulns["probability"] * asset_vulns["technical_impact"]
    asset_vulns["nvd_link"] = "https://nvd.nist.gov/vuln/detail/" + asset_vulns["cve_id"]
    vuln_columns = ["nvd_link", "product", "published", "known_exploited", "model_probability", "impact_subscore",
                    "impact_source", "contribution", "epss_score", "cvss3_base"]
    if "listed_in_kev_within_horizon" in asset_vulns.columns:
        vuln_columns.insert(4, "listed_in_kev_within_horizon")
    st.dataframe(
        asset_vulns.sort_values("contribution", ascending=False)[vuln_columns], hide_index=True, width="stretch", height=320,
        column_config={
            "nvd_link": st.column_config.LinkColumn("CVE", display_text=r"https://nvd\.nist\.gov/vuln/detail/(.*)"),
            "product": "Product", "published": st.column_config.DateColumn("Published"),
            "known_exploited": st.column_config.CheckboxColumn("In KEV already"),
            "listed_in_kev_within_horizon": st.column_config.CheckboxColumn("Added to KEV within 90 days"),
            "model_probability": st.column_config.NumberColumn("Model probability", format="%.5f",
                                                               help="Calibrated probability of a KEV listing within 90 days"),
            "impact_subscore": st.column_config.NumberColumn("Impact (0-6)", format="%.1f"),
            "impact_source": "Impact source",
            "contribution": st.column_config.NumberColumn("Contribution", format="%.4f"),
            "epss_score": st.column_config.NumberColumn("EPSS", format="%.4f"),
            "cvss3_base": st.column_config.NumberColumn("CVSS v3", format="%.1f"),
        })

    # Why does the model rate the main (not yet KEV-listed) driver highly?
    candidates = asset_vulns[~asset_vulns["known_exploited"]].sort_values("contribution", ascending=False)
    if explanations is not None and not candidates.empty:
        driver = candidates.iloc[0]["cve_id"]
        rows = explanations[explanations["cve_id"] == driver]
        if not rows.empty:
            st.markdown(f"**Why the model rates {driver} as it does** (top feature contributions; attribution, not causation)")
            charts.show(charts.local_explanation_chart(rows))
            for text in rows.sort_values("position")["explanation"]:
                st.markdown(f"- {text}")
