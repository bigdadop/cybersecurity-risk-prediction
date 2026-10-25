"""Inference stage: score CVEs and assets on the scoring dates.

For every scoring date in the config (risk_scoring.scoring_dates):
  1. predict p (calibrated probability of a KEV listing within 90 days) for every
     eligible CVE; CVEs already in KEV get p = 1.0
  2. technical impact t = CVSS v3.x impact sub-score / 6, or the regression estimate
     when no CVSS v3.x score is known on that date
  3. find the vulnerabilities open on each SYNTHETIC asset on that date
  4. asset likelihood, impact, risk score, category, drivers and suggestions
  5. SHAP explanations for the CVEs shown on the dashboard

On the 'backtest' date (whose 90-day outcome is already known) it also runs a
SEMI-SYNTHETIC asset check: real KEV outcomes, simulated asset-CVE assignments.

Outputs: artifacts/risk/<date name>_*.parquet and artifacts/risk/scoring_summary.json
Run:  python -m src.models.predict
"""

import numpy as np
import pandas as pd

from src.config import load_config, project_path
from src.data.dataset import scoring_dates
from src.data.feature_engineering import prepare_static_features
from src.data.ingest import load_interim_tables, load_manifest
from src.data.labels import label_window_end
from src.data.synthetic_inventory import load_inventory, open_vulnerabilities_on
from src.data.validate import validate_model_frame
from src.explainability.shap_explainer import explain_rows, make_explainer
from src.models.train_classifier import predict_probability
from src.models.train_regressor import IMPACT_MAX, predict_impact
from src.risk.categories import CATEGORY_ORDER
from src.risk.ranking import attach_explanations, rank_assets
from src.risk.scoring import score_assets
from src.services.artifacts import artifact_dir, load_json, load_model, save_json
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)


def predict_cves(frame, model, impact_model, cves, config):
    """CVE table with probability, technical impact and where the impact came from."""
    validate_model_frame(frame, config, require_label=False)
    result = frame[["cve_id", "cutoff", "published", "known_exploited", "label", "cvss3_base", "cvss3_impact",
                    "cvss3_source", "cvss2_base", "epss_score", "epss_percentile", "exploitdb_count",
                    "vendor", "cna", "age_days"]].copy()
    eligible = frame["known_exploited"] == 0
    result["model_probability"] = np.nan
    result.loc[eligible, "model_probability"] = predict_probability(model, frame[eligible], config)
    result["probability"] = result["model_probability"].where(eligible, config["risk_scoring"]["known_exploited_probability"])

    # Technical impact: the CVSS v3.x impact sub-score known on the date, else the estimate.
    missing = result["cvss3_impact"].isna()
    result["impact_source"] = np.where(missing, "estimated", "cvss_" + result["cvss3_source"])
    result["impact_subscore"] = result["cvss3_impact"]
    if missing.any():
        text = cves.set_index("cve_id").loc[result.loc[missing, "cve_id"], ["description", "source_identifier"]]
        result.loc[missing, "impact_subscore"] = predict_impact(impact_model, text.reset_index())
    result["technical_impact"] = (result["impact_subscore"] / IMPACT_MAX).clip(0, 1)
    return result


def mark_outcomes(open_vulns, ranked, date, kev, config):
    """On a date whose 90-day outcome is known: flag open CVEs that CISA added to KEV
    within the horizon (real outcome) and count them per asset (simulated assignment)."""
    end = label_window_end(date, config["study"]["horizon_days"])
    listed = set(kev.loc[(kev["date_added"] >= date) & (kev["date_added"] < end), "cve_id"])
    open_vulns["listed_in_kev_within_horizon"] = open_vulns["cve_id"].isin(listed) & ~open_vulns["known_exploited"]
    counts = open_vulns.groupby("asset_id")["listed_in_kev_within_horizon"].sum()
    ranked["new_kev_listings_within_horizon"] = ranked["asset_id"].map(counts).fillna(0).astype(int)
    return open_vulns, ranked


def score_one_date(name, date, context, config):
    tables, static, assets, asset_vulns = context["tables"], context["static"], context["assets"], context["asset_vulns"]
    frame = pd.read_parquet(project_path(config, "processed") / "scoring" / f"{name}.parquet")
    predictions = predict_cves(frame, context["model"], context["impact_model"], tables["cves"], config)

    # Vulnerabilities open on each synthetic asset on this date.
    open_vulns = open_vulnerabilities_on(date, assets, asset_vulns, static)
    open_vulns = open_vulns.merge(predictions[["cve_id", "probability", "model_probability", "technical_impact",
                                               "impact_subscore", "impact_source", "known_exploited", "cvss3_base",
                                               "epss_score"]], on="cve_id", how="inner")
    open_vulns["known_exploited"] = open_vulns["known_exploited"].astype(bool)
    present = assets[assets["deployed_date"] < date]
    scored = score_assets(present, open_vulns, config)
    ranked = attach_explanations(rank_assets(scored, config["risk_scoring"]["categories"]), open_vulns)
    ranked["scoring_date"] = date
    outcome_known = bool(frame["label"].notna().any())
    if outcome_known:
        open_vulns, ranked = mark_outcomes(open_vulns, ranked, date, tables["kev"], config)

    # CVEs to explain: every CVE open on an asset + the 200 highest-probability CVEs.
    shown = set(open_vulns.loc[~open_vulns["known_exploited"], "cve_id"])
    top = predictions[predictions["known_exploited"] == 0].nlargest(200, "probability")
    shown |= set(top["cve_id"])
    to_explain = frame[frame["cve_id"].isin(shown) & (frame["known_exploited"] == 0)]
    explanations = explain_rows(context["explainer"], to_explain, config["explainability"]["top_features_per_prediction"])
    # Rank of each CVE among all eligible CVEs on this date (1 = highest probability).
    predictions["rank_among_eligible"] = predictions["model_probability"].rank(ascending=False, method="min")
    cve_table = predictions[predictions["cve_id"].isin(shown | set(open_vulns["cve_id"]))].copy()

    out = artifact_dir(config, "risk")
    ranked.to_parquet(out / f"{name}_assets.parquet", index=False)
    open_vulns.to_parquet(out / f"{name}_asset_vulnerabilities.parquet", index=False)
    cve_table.to_parquet(out / f"{name}_cves.parquet", index=False)
    explanations.to_parquet(out / f"{name}_cve_explanations.parquet", index=False)

    counts = ranked["risk_category"].value_counts()
    summary = {"date": f"{date:%Y-%m-%d}", "assets_scored": len(ranked),
               "open_asset_vulnerabilities": len(open_vulns),
               "distinct_open_cves": int(open_vulns["cve_id"].nunique()),
               "known_exploited_open": int(open_vulns["known_exploited"].sum()),
               "eligible_cves_scored": int((predictions["known_exploited"] == 0).sum()),
               "category_counts": {c: int(counts.get(c, 0)) for c in CATEGORY_ORDER},
               "impact_sources": open_vulns["impact_source"].value_counts().to_dict(),
               "outcome_known": outcome_known}
    if outcome_known:
        summary["open_cves_listed_in_kev_within_horizon"] = int(
            open_vulns.loc[open_vulns["listed_in_kev_within_horizon"], "cve_id"].nunique())
    log.info("%s (%s): %d assets scored, %d open (asset, CVE) pairs, categories %s", name, f"{date:%Y-%m-%d}",
             len(ranked), len(open_vulns), summary["category_counts"])
    return summary


def run_predictions(config):
    tables = load_interim_tables(config)
    manifest = load_manifest(config)
    assets, _, asset_vulns = load_inventory(config)
    context = {
        "tables": tables, "static": prepare_static_features(tables, config), "assets": assets,
        "asset_vulns": asset_vulns, "model": load_model(config, "selected_calibrated"),
        "impact_model": load_model(config, "impact_regressor"), "explainer": make_explainer(config),
    }
    training = load_json(artifact_dir(config, "models") / "training_summary.json", {})
    results = {"selected_model": training.get("selected_model"), "dates": {}}
    for name, date in scoring_dates(config, manifest).items():
        results["dates"][name] = score_one_date(name, date, context, config)
    save_json(results, artifact_dir(config, "risk") / "scoring_summary.json")
    return results


def main():
    setup_logging()
    run_predictions(load_config())


if __name__ == "__main__":
    main()
