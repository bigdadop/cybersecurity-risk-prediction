"""Application-defined risk categories for the 0-100 asset risk score.

These bands are a presentation choice made for this prototype (configured in
risk_scoring.categories). They are NOT taken from an external standard such as
CVSS severity ratings, and they have not been validated against real incidents.
"""

CATEGORY_ORDER = ["Critical", "High", "Medium", "Low"]

CATEGORY_MEANING = {
    "Critical": "Review first: high chance that an open vulnerability is (or becomes) known-exploited, on an important or exposed asset.",
    "High": "Review soon: clear exploitation signal or an important asset with notable open vulnerabilities.",
    "Medium": "Plan remediation in the normal patch cycle.",
    "Low": "No strong signal on the scoring date; keep monitoring.",
}


def sorted_thresholds(thresholds):
    """[(category, lower bound)] from the highest lower bound to the lowest."""
    if not thresholds:
        raise ValueError("risk_scoring.categories is empty")
    if min(thresholds.values()) != 0:
        raise ValueError("The lowest risk category must start at 0 so every score gets a category")
    return sorted(thresholds.items(), key=lambda item: item[1], reverse=True)


def risk_category(score, thresholds):
    """Category for one score: the first band whose lower bound the score reaches."""
    if score is None or score != score:  # None or NaN
        return "Unscored"
    for category, lower_bound in sorted_thresholds(thresholds):
        if score >= lower_bound:
            return category
    return sorted_thresholds(thresholds)[-1][0]


def describe_thresholds(thresholds):
    """Human-readable bands, e.g. ['Critical: 50-100', 'High: 25-<50', ...]."""
    bands, upper = [], None
    for category, lower in sorted_thresholds(thresholds):
        bands.append(f"{category}: {lower:g}-{upper:g} (exclusive)" if upper is not None else f"{category}: {lower:g}-100")
        upper = lower
    return bands
