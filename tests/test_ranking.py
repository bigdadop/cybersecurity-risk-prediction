"""Asset ranking order, risk categories and explanation text."""

import pandas as pd
import pytest

from src.risk.categories import describe_thresholds, risk_category
from src.risk.ranking import attach_explanations, mitigation_suggestions, rank_assets


def test_category_thresholds(config):
    thresholds = config["risk_scoring"]["categories"]
    assert risk_category(100, thresholds) == "Critical"
    assert risk_category(50, thresholds) == "Critical"  # lower bounds are inclusive
    assert risk_category(49.999, thresholds) == "High"
    assert risk_category(25, thresholds) == "High"
    assert risk_category(10, thresholds) == "Medium"
    assert risk_category(9.99, thresholds) == "Low"
    assert risk_category(0, thresholds) == "Low"
    assert risk_category(float("nan"), thresholds) == "Unscored"
    assert len(describe_thresholds(thresholds)) == 4


def test_thresholds_must_start_at_zero():
    with pytest.raises(ValueError):
        risk_category(5, {"High": 50, "Low": 1})


def test_rank_order_and_ties(config):
    scored = pd.DataFrame({"asset_id": ["B", "A", "C", "D"], "risk_score": [50.0, 50.0, 80.0, 10.0],
                           "likelihood": [0.5, 0.5, 0.9, 0.2]})
    ranked = rank_assets(scored, config["risk_scoring"]["categories"])
    assert ranked["asset_id"].tolist() == ["C", "A", "B", "D"]  # equal scores and likelihood: by asset ID
    assert ranked["rank"].tolist() == [1, 2, 3, 4]
    assert ranked["risk_category"].tolist() == ["Critical", "Critical", "Critical", "Medium"]


def test_drivers_and_suggestions():
    ranked = pd.DataFrame({"asset_id": ["A", "B"], "internet_facing": [True, False], "edr_installed": ["no", "yes"],
                           "mfa_enforced": ["n/a", "n/a"], "remote_access": [False, False],
                           "admin_interface_exposed": ["no", "no"], "patch_maturity": ["slow", "fast"], "rank": [1, 2]})
    vulns = pd.DataFrame({"asset_id": ["A", "A"], "cve_id": ["CVE-1", "CVE-2"], "probability": [1.0, 0.2],
                          "technical_impact": [0.9, 1.0], "known_exploited": [True, False], "product": ["P", "P"]})
    result = attach_explanations(ranked, vulns).set_index("asset_id")
    assert result.loc["A", "primary_risk_drivers"].startswith("CVE-1 (already in CISA KEV)")
    assert "KEV" in result.loc["A", "suggested_actions"] and "EDR" in result.loc["A", "suggested_actions"]
    assert result.loc["B", "primary_risk_drivers"] == "No open vulnerabilities"
    suggestions = mitigation_suggestions(ranked.iloc[1], vulns.iloc[0:0])
    assert suggestions == ["No urgent action indicated; keep in the regular patch and monitoring cycle."]
