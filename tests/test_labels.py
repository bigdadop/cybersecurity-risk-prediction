"""Label rule, eligibility, split order and - most importantly - leakage."""

import pandas as pd
import pytest

from src.config import all_cutoffs
from src.data.feature_engineering import all_feature_names, build_features_at, prepare_static_features
from src.data.labels import (check_label_windows_complete, check_split_order, eligible_cves, label_window_end,
                             make_labels)
from tests.conftest import CUTOFF, make_epss, make_world

FORBIDDEN_COLUMNS = {"has_cisa_kev_fields", "cisaExploitAdd", "date_added", "due_date", "known_ransomware_use",
                     "vulnerability_name", "label"}


def features_for(world, config, cutoff=CUTOFF):
    static = prepare_static_features(world, config)
    epss = make_epss(world["cves"]["cve_id"])
    return build_features_at(cutoff, static, world, epss, epss, config).set_index("cve_id")


def test_eligibility_rules(world):
    eligible = set(eligible_cves(world["cves"], world["kev"], CUTOFF)["cve_id"])
    assert "CVE-2023-0005" not in eligible  # already in KEV before the cutoff
    assert "CVE-2024-0007" not in eligible  # published on the cutoff day itself
    assert {"CVE-2023-0001", "CVE-2024-0004", "CVE-2024-0006", "CVE-2012-0003"} <= eligible


def test_label_window(world):
    ids = pd.Series(["CVE-2024-0004", "CVE-2024-0006", "CVE-2023-0001"])
    labels = make_labels(ids, world["kev"], CUTOFF, horizon_days=90)
    assert labels.tolist() == [1, 0, 0]  # inside the window / after the window / never listed
    # The window end is exclusive: a listing exactly 90 days later is outside the window.
    kev = pd.DataFrame({"cve_id": ["CVE-2024-0004"], "date_added": [CUTOFF + pd.Timedelta(days=90)]})
    assert make_labels(ids[:1], kev, CUTOFF, 90).tolist() == [0]
    kev["date_added"] = CUTOFF  # listed on the cutoff day: inside the window
    assert make_labels(ids[:1], kev, CUTOFF, 90).tolist() == [1]


def test_label_window_end():
    assert label_window_end("2024-07-01", 90) == pd.Timestamp("2024-09-29")


def test_incomplete_label_windows_are_rejected():
    with pytest.raises(ValueError, match="end after the KEV snapshot"):
        check_label_windows_complete([pd.Timestamp("2026-10-01")], 90, "2026-10-25")
    check_label_windows_complete([pd.Timestamp("2026-07-01")], 90, "2026-10-25")


def test_split_order(config):
    check_split_order(all_cutoffs(config), config["study"]["horizon_days"])  # the configured splits are valid
    overlapping = {"train": [pd.Timestamp("2024-01-01")], "test": [pd.Timestamp("2024-02-01")]}
    with pytest.raises(ValueError, match="overlap"):
        check_split_order(overlapping, 90)


def test_configured_splits_are_chronological(config):
    splits = all_cutoffs(config)
    assert max(splits["train"]) < min(splits["validation"]) < max(splits["validation"]) < min(splits["test"])


def test_nvd_data_is_used_only_after_its_analysis_date(world, config):
    features = features_for(world, config)
    # NVD analysed CVE-2024-0002 after the cutoff: the CNA's v3 score is used instead.
    assert features.loc["CVE-2024-0002", "cvss3_source"] == "cna"
    assert features.loc["CVE-2024-0002", "cvss3_base"] == 5.5
    assert features.loc["CVE-2024-0002", "vendor"] == "unknown"
    assert features.loc["CVE-2024-0002", "nvd_analysed"] == 0
    # Analysed before the cutoff: NVD's score and product data are used.
    assert features.loc["CVE-2023-0001", "cvss3_source"] == "nvd"
    assert features.loc["CVE-2023-0001", "vendor"] == "acme"
    # Old CVE whose v3 score NVD added later at an unknown date: v3 not used, v2 used.
    assert features.loc["CVE-2012-0003", "cvss3_source"] == "not_scored"
    assert features.loc["CVE-2012-0003", "cvss2_base"] == 9.3


def test_exploits_and_kev_history_only_count_the_past(world, config):
    features = features_for(world, config)
    assert features.loc["CVE-2023-0001", "exploitdb_count"] == 1
    assert features.loc["CVE-2024-0004", "exploitdb_count"] == 0  # its exploit is dated after the cutoff
    # One KEV entry for vendor 'acme' was added before the cutoff (CVE-2023-0005).
    assert features.loc["CVE-2023-0001", "kev_vendor_prior_count"] == 1
    assert features.loc["CVE-2023-0001", "kev_product_prior_count"] == 1  # same product: acme:gateway
    assert features.loc["CVE-2024-0004", "kev_product_prior_count"] == 0  # acme:portal has no KEV history


def test_future_information_cannot_change_the_features(world, config):
    """Change everything dated on/after the cutoff; the features must stay identical."""
    before = features_for(world, config)

    future = make_world()
    future["kev"] = pd.concat([future["kev"], pd.DataFrame({
        "cve_id": ["CVE-2023-0001", "CVE-2012-0003"], "date_added": [CUTOFF, CUTOFF + pd.Timedelta(days=30)]})],
        ignore_index=True)
    future["exploitdb"] = pd.concat([future["exploitdb"], pd.DataFrame({
        "cve_id": ["CVE-2024-0006", "CVE-2024-0008"], "exploit_id": [3, 4],
        "exploit_date": [CUTOFF, CUTOFF + pd.Timedelta(days=1)], "type": "remote", "platform": "x"})], ignore_index=True)
    # NVD analyses the unscored CVE after the cutoff and gives it a critical score.
    cves = future["cves"].set_index("cve_id")
    cves.loc["CVE-2024-0008", ["nvd_cvss3_base", "nvd_cvss3_impact", "nvd_cvss3_vector"]] = [10.0, 6.0, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"]
    future["cves"] = cves.reset_index()
    future["nvd_analysis"] = pd.concat([future["nvd_analysis"], pd.DataFrame([{
        "cve_id": "CVE-2024-0008", "initial_analysis_date": CUTOFF + pd.Timedelta(days=3), "details_logged": True,
        "added_cvss3": True, "added_cvss2": False, "added_cpe": False, "added_cwe": False}])], ignore_index=True)

    after = features_for(future, config)
    columns = all_feature_names(config)
    pd.testing.assert_frame_equal(before.loc[:, columns].sort_index(), after.loc[before.index, columns].sort_index())


def test_label_related_fields_are_never_features(config):
    assert not FORBIDDEN_COLUMNS & set(all_feature_names(config))
