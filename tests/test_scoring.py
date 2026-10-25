"""Risk scoring formula on hand-calculated examples."""

import numpy as np
import pandas as pd
import pytest

from src.risk.scoring import (aggregate_impact, combine_probabilities, criticality_weight, exposure_factor,
                              risk_score, score_assets, vulnerability_probabilities)


def test_combine_probabilities_known_values():
    assert combine_probabilities([]) == 0.0
    assert combine_probabilities([0.5, 0.5]) == pytest.approx(0.75)
    assert combine_probabilities([0.2]) == pytest.approx(0.2)
    assert combine_probabilities([1.0, 0.1]) == 1.0
    # Many tiny probabilities: 1 - (1 - 1e-6)^1000 = 0.0009995...
    assert combine_probabilities([1e-6] * 1000) == pytest.approx(1 - (1 - 1e-6) ** 1000, rel=1e-9)


def test_aggregate_impact():
    assert aggregate_impact([0.9, 0.1], [1.0, 0.0]) == pytest.approx(0.9)  # weighted by probability
    assert aggregate_impact([0.0, 0.0], [1.0, 0.5]) == pytest.approx(0.75)  # all p = 0 -> plain average
    assert aggregate_impact([0.1, 0.9], [1.0, 0.2], method="max") == 1.0
    assert aggregate_impact([], []) == 0.0
    with pytest.raises(ValueError):
        aggregate_impact([0.1], [0.5], method="median")


def test_risk_score_range_and_validation():
    assert risk_score(1.0, 1.0) == 100.0
    assert risk_score(0.5, 0.4) == pytest.approx(20.0)
    assert risk_score(0.0, 1.0) == 0.0
    with pytest.raises(ValueError):
        risk_score(1.2, 0.5)
    with pytest.raises(ValueError):
        risk_score(0.5, -0.1)


def test_configured_weights(config):
    assert exposure_factor(True, config) == 1.0
    assert exposure_factor(False, config) == 0.5
    assert criticality_weight(4, config) == 1.0
    assert criticality_weight(1, config) == 0.25
    with pytest.raises(ValueError):
        criticality_weight(9, config)


def test_known_exploited_cves_get_probability_one(config):
    predictions = pd.Series([0.01, 0.2], index=["CVE-1", "CVE-2"])
    probabilities = vulnerability_probabilities(predictions, {"CVE-2"}, config)
    assert probabilities["CVE-2"] == 1.0 and probabilities["CVE-1"] == 0.01


def test_score_assets_end_to_end(config):
    assets = pd.DataFrame({"asset_id": ["A", "B", "C"], "internet_facing": [True, False, True], "criticality": [4, 4, 1]})
    vulns = pd.DataFrame({"asset_id": ["A", "A", "B"], "cve_id": ["X", "Y", "X"], "probability": [0.5, 0.5, 0.5],
                          "technical_impact": [1.0, 1.0, 1.0], "known_exploited": [False, False, False]})
    scored = score_assets(assets, vulns, config).set_index("asset_id")
    # A: L = 1.0 * (1 - 0.5*0.5) = 0.75, I = 1.0 * 1.0 -> 75
    assert scored.loc["A", "risk_score"] == pytest.approx(75.0)
    # B: internal (0.5) * 0.5 = 0.25, I = 1.0 -> 25
    assert scored.loc["B", "risk_score"] == pytest.approx(25.0)
    # C: no open vulnerabilities -> 0
    assert scored.loc["C", "risk_score"] == 0.0 and scored.loc["C", "open_cves"] == 0
    assert np.isfinite(scored["risk_score"]).all()
    assert scored["risk_score"].between(0, 100).all()
