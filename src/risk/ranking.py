"""Rank assets by risk and describe why each asset ranks where it does.

  rank_assets()        highest risk first (ties: higher likelihood, then asset ID)
  vulnerability_drivers()  the open CVEs that contribute most to an asset's score
  mitigation_suggestions() rule-based review suggestions (simple, transparent rules;
                       they support an analyst and are never executed automatically)
"""

import pandas as pd

from src.risk.categories import risk_category


def rank_assets(scored, thresholds):
    ranked = scored.sort_values(["risk_score", "likelihood", "asset_id"], ascending=[False, False, True]).copy()
    ranked["rank"] = range(1, len(ranked) + 1)
    ranked["risk_category"] = ranked["risk_score"].map(lambda s: risk_category(s, thresholds))
    return ranked.reset_index(drop=True)


def vulnerability_drivers(open_vulns, top_n=3):
    """Top contributing open CVEs per asset. Contribution = p_i x t_i, i.e. the CVE's
    chance of being known-exploited times its technical impact."""
    frame = open_vulns.copy()
    frame["contribution"] = frame["probability"] * frame["technical_impact"]
    frame = frame.sort_values(["asset_id", "contribution"], ascending=[True, False])
    return frame.groupby("asset_id").head(top_n)


def driver_text(row):
    """One short phrase for one driving CVE, e.g. 'CVE-2024-3400 (in KEV)'."""
    if row["known_exploited"]:
        return f"{row['cve_id']} (already in CISA KEV)"
    return f"{row['cve_id']} (p={row['probability']:.1%})"


def mitigation_suggestions(asset, asset_vulns):
    """Rule-based suggestions for an analyst. Each rule is stated in plain words."""
    suggestions = []
    known = asset_vulns[asset_vulns["known_exploited"]]
    if len(known):
        products = ", ".join(sorted(set(known["product"]))[:3])
        suggestions.append(f"Patch or mitigate {len(known)} vulnerability(ies) already in CISA KEV ({products}) first.")
    likely = asset_vulns[(~asset_vulns["known_exploited"]) & (asset_vulns["probability"] >= 0.05)]
    if len(likely):
        suggestions.append(f"Prioritise {len(likely)} open CVE(s) with an estimated >=5% chance of KEV listing within 90 days.")
    if asset["internet_facing"] and len(asset_vulns):
        suggestions.append("Internet-facing: verify exposure is necessary and restrict access (VPN, allow-lists, WAF).")
    if asset.get("admin_interface_exposed") == "yes":
        suggestions.append("Management interface reachable from the internet: restrict it to an admin network.")
    if asset.get("edr_installed") == "no":
        suggestions.append("No endpoint detection and response (EDR) agent recorded: deploy one or add compensating monitoring.")
    if asset.get("remote_access") and asset.get("mfa_enforced") == "no":
        suggestions.append("Remote access without multi-factor authentication (MFA): enforce MFA.")
    if asset.get("patch_maturity") == "slow":
        suggestions.append("Slow patch cadence: review the patch process and maintenance windows for this asset.")
    if not suggestions:
        suggestions.append("No urgent action indicated; keep in the regular patch and monitoring cycle.")
    return suggestions


def attach_explanations(ranked, open_vulns, top_n=3):
    """Add driver and suggestion text columns to the ranked asset table."""
    drivers = vulnerability_drivers(open_vulns, top_n)
    text = drivers.groupby("asset_id").apply(lambda g: "; ".join(driver_text(r) for _, r in g.iterrows()),
                                             include_groups=False)
    by_asset = {asset_id: group for asset_id, group in open_vulns.groupby("asset_id")}
    empty = open_vulns.iloc[0:0]
    result = ranked.copy()
    result["primary_risk_drivers"] = result["asset_id"].map(text).fillna("No open vulnerabilities")
    result["suggested_actions"] = [
        " | ".join(mitigation_suggestions(row, by_asset.get(row["asset_id"], empty)))
        for _, row in result.iterrows()
    ]
    return result


def top_assets(ranked, n=10):
    return ranked.nsmallest(n, "rank") if len(ranked) else pd.DataFrame(columns=ranked.columns)
