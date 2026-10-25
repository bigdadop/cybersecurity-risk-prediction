"""Combined risk scoring: risk = likelihood x impact (application-defined).

Definitions (all settings live in config: risk_scoring):

  p_i      probability that open vulnerability i is in CISA KEV by the end of the horizon
           = the calibrated model probability, or 1.0 if it is already in KEV.
  L_vuln   probability that AT LEAST ONE open vulnerability on the asset is (or becomes)
           known-exploited = 1 - prod(1 - p_i). This assumes the vulnerabilities are
           independent, which is a simplification.
  x        exposure factor (assumption, not learned): 1.0 internet-facing, 0.5 internal.
  L        asset likelihood = x * L_vuln                                  (0-1)
  t_i      technical impact of vulnerability i = CVSS v3.x impact sub-score / 6 (0-1);
           estimated by the regression model when no v3.x score exists.
  T        asset technical impact = average of t_i weighted by p_i (or the maximum t_i).
  c        criticality weight from the asset's business tier (1-4 -> 0.25-1.0).
  I        asset impact = c * T                                           (0-1)
  score    = 100 * L * I                                                  (0-100)

This is a decision-support heuristic for ranking, not a validated industry formula.
"""

import numpy as np
import pandas as pd


def combine_probabilities(probabilities):
    """1 - prod(1 - p), computed with logarithms so hundreds of tiny p values stay accurate."""
    p = np.clip(np.asarray(probabilities, dtype=float), 0.0, 1.0)
    if p.size == 0:
        return 0.0
    if (p >= 1.0).any():
        return 1.0
    return float(-np.expm1(np.sum(np.log1p(-p))))


def aggregate_impact(probabilities, impacts, method="likelihood_weighted"):
    """Asset technical impact (0-1) from its open vulnerabilities."""
    p = np.asarray(probabilities, dtype=float)
    t = np.asarray(impacts, dtype=float)
    if t.size == 0:
        return 0.0
    if method == "max":
        return float(t.max())
    if method == "likelihood_weighted":
        return float(np.average(t, weights=p)) if p.sum() > 0 else float(t.mean())
    raise ValueError(f"Unknown impact_aggregation '{method}' (use 'likelihood_weighted' or 'max')")


def exposure_factor(internet_facing, config):
    factors = config["risk_scoring"]["exposure_factor"]
    return factors["internet_facing"] if internet_facing else factors["internal"]


def criticality_weight(tier, config):
    weights = {int(k): float(v) for k, v in config["risk_scoring"]["criticality_weight"].items()}
    if int(tier) not in weights:
        raise ValueError(f"No criticality weight configured for tier {tier}")
    return weights[int(tier)]


def risk_score(likelihood, impact):
    """0-100 score from a likelihood and an impact that are both in 0-1."""
    for name, value in (("likelihood", likelihood), ("impact", impact)):
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"{name} must be between 0 and 1, got {value}")
    return 100.0 * likelihood * impact


def vulnerability_probabilities(predictions, known_exploited_ids, config):
    """Per-CVE probability p_i: model probability, or the configured value (1.0) for
    CVEs already in KEV on the scoring date."""
    p = predictions.copy()
    known = p.index.isin(list(known_exploited_ids))
    p[known] = config["risk_scoring"]["known_exploited_probability"]
    return p


def score_assets(assets, open_vulns, config):
    """Score every asset.

    assets      one row per asset: asset_id, internet_facing, criticality
    open_vulns  one row per (asset_id, cve_id) open on the scoring date, with columns
                probability (p_i) and technical_impact (t_i, 0-1)
    Returns `assets` with likelihood, impact, risk_score and summary columns added."""
    method = config["risk_scoring"]["impact_aggregation"]
    grouped = {asset_id: group for asset_id, group in open_vulns.groupby("asset_id")}
    rows = []
    for asset in assets.itertuples(index=False):
        group = grouped.get(asset.asset_id)
        probabilities = group["probability"].to_numpy() if group is not None else np.array([])
        impacts = group["technical_impact"].to_numpy() if group is not None else np.array([])
        vuln_likelihood = combine_probabilities(probabilities)
        exposure = exposure_factor(asset.internet_facing, config)
        technical = aggregate_impact(probabilities, impacts, method)
        weight = criticality_weight(asset.criticality, config)
        likelihood = exposure * vuln_likelihood
        impact = weight * technical
        rows.append({
            "asset_id": asset.asset_id,
            "open_cves": int(len(probabilities)),
            "known_exploited_open_cves": int((group["known_exploited"]).sum()) if group is not None else 0,
            "vulnerability_likelihood": vuln_likelihood,
            "exposure_factor": exposure,
            "likelihood": likelihood,
            "technical_impact": technical,
            "criticality_weight": weight,
            "impact": impact,
            "risk_score": risk_score(likelihood, impact),
        })
    return assets.merge(pd.DataFrame(rows), on="asset_id", how="left")
