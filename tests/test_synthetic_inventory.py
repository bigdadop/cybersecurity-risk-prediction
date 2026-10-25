"""The synthetic inventory is reproducible and its open/patched logic is correct."""

import copy

import numpy as np
import pandas as pd

from src.data.synthetic_inventory import (match_product_cves, open_vulnerabilities_on, role_counts,
                                          simulate_assets, simulate_vulnerabilities)


def small_config(config, n_assets=40):
    settings = copy.deepcopy(config)
    settings["synthetic_inventory"]["n_assets"] = n_assets
    return settings


def test_role_counts_add_up():
    for n in (40, 240, 1000):
        assert sum(role_counts(n).values()) == n


def test_same_seed_same_inventory(config):
    settings = small_config(config)
    latest = pd.Timestamp("2026-10-25")
    first = simulate_assets(settings, np.random.default_rng(7), latest)
    second = simulate_assets(settings, np.random.default_rng(7), latest)
    pd.testing.assert_frame_equal(first[0], second[0])
    pd.testing.assert_frame_equal(first[1], second[1])
    assert (first[0]["data_origin"] == "synthetic").all()
    assert first[0]["asset_id"].is_unique


def test_product_matching_uses_vendor_and_product():
    products = pd.DataFrame({"cve_id": ["CVE-1", "CVE-2", "CVE-3"], "part": ["a", "a", "a"],
                             "vendor": ["google", "google", "mozilla"], "product": ["chrome", "chrome_os", "firefox"]})
    matched = match_product_cves(products, {"Chrome": ("google", r"chrome"), "Firefox": ("mozilla", r"firefox")})
    assert matched == {"Chrome": {"CVE-1"}, "Firefox": {"CVE-3"}}


def test_open_vulnerabilities_respect_dates_and_patches():
    assets = pd.DataFrame({"asset_id": ["A", "B"], "deployed_date": pd.to_datetime(["2024-01-01", "2026-09-01"])})
    vulns = pd.DataFrame({
        "asset_id": ["A", "A", "A", "A", "B"],
        "cve_id": ["CVE-OPEN", "CVE-PATCHED", "CVE-NEVER", "CVE-FUTURE", "CVE-B"],
        "product": "P",
        "published": pd.to_datetime(["2026-06-20", "2026-01-01", "2025-01-01", "2026-08-01", "2026-06-01"]),
        "patch_delay_days": [30.0, 10.0, np.inf, 1.0, 1000.0],
    })
    static = pd.DataFrame({"nvd_cpe_from": pd.to_datetime(["2026-06-21", "2026-01-02", "2025-01-02", "2026-08-02",
                                                            "2026-06-02"])},
                          index=["CVE-OPEN", "CVE-PATCHED", "CVE-NEVER", "CVE-FUTURE", "CVE-B"])
    open_now = open_vulnerabilities_on("2026-07-01", assets, vulns, static)
    # open: published before the date, product data known, not patched yet (20 June + 30 days > 1 July)
    # never patched stays open; patched long ago is closed; published after the date is not open;
    # asset B did not exist yet on that date.
    assert set(open_now["cve_id"]) == {"CVE-OPEN", "CVE-NEVER"}


def test_vulnerabilities_only_after_deployment(config):
    settings = small_config(config, 20)
    rng = np.random.default_rng(1)
    assets, software = simulate_assets(settings, rng, pd.Timestamp("2026-10-25"))
    published = pd.Series(pd.date_range("2018-01-01", periods=3000, freq="D"), index=[f"CVE-X-{i}" for i in range(3000)])
    product_cves = {product: set(published.index) for product in software["product"].unique()}
    vulns = simulate_vulnerabilities(assets, software, product_cves, published, settings, rng)
    merged = vulns.merge(assets[["asset_id", "deployed_date"]], on="asset_id")
    assert (merged["published"] >= merged["deployed_date"]).all()
    share = len(vulns) / sum(len([c for c in product_cves[p] if published[c] >= assets.set_index("asset_id").loc[a, "deployed_date"]])
                             for a, p in software.itertuples(index=False))
    assert abs(share - settings["synthetic_inventory"]["version_applicability"]) < 0.05
