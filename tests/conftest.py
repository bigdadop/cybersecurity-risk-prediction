"""Shared test fixtures: a tiny, hand-made 'world' of CVEs, KEV entries, exploits and
NVD analysis events. These are SYNTHETIC fixtures for unit tests only; passing these
tests says the code follows its rules, not that the model predicts well."""

import copy

import numpy as np
import pandas as pd
import pytest

from src.config import load_config

CUTOFF = pd.Timestamp("2024-07-01")


def cve_row(cve_id, published, cna="psirt@example.com", nvd_vector=None, nvd_base=None, nvd_impact=None,
            cna_vector=None, cna_base=None, cna_impact=None, v2=None, description="A vulnerability.", products=0,
            cwe_nvd=None, cwe_cna=None):
    return {"cve_id": cve_id, "source_identifier": cna, "published": pd.Timestamp(published),
            "last_modified": pd.Timestamp(published), "vuln_status": "Analyzed", "description": description,
            "cwe_nvd": cwe_nvd, "cwe_cna": cwe_cna, "n_references": 1, "has_cisa_kev_fields": False,
            "nvd_cvss3_vector": nvd_vector, "nvd_cvss3_base": nvd_base, "nvd_cvss3_exploitability": 3.9 if nvd_base else None,
            "nvd_cvss3_impact": nvd_impact, "cna_cvss3_vector": cna_vector, "cna_cvss3_base": cna_base,
            "cna_cvss3_exploitability": 3.9 if cna_base else None, "cna_cvss3_impact": cna_impact,
            "nvd_cvss2_base": v2, "cvss4_base": None, "n_products": products}


VECTOR_CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
VECTOR_LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"


def make_world():
    cves = pd.DataFrame([
        # Analysed by NVD long before the cutoff, with a v3 score added at that analysis.
        cve_row("CVE-2023-0001", "2023-01-10", nvd_vector=VECTOR_CRITICAL, nvd_base=9.8, nvd_impact=5.9, products=1,
                cwe_nvd="CWE-78", description="Remote code execution via command injection."),
        # NVD analysis happens AFTER the cutoff: only the CNA's score may be used.
        cve_row("CVE-2024-0002", "2024-05-01", nvd_vector=VECTOR_CRITICAL, nvd_base=9.8, nvd_impact=5.9,
                cna_vector=VECTOR_LOCAL, cna_base=5.5, cna_impact=3.6, products=1),
        # Old CVE (before the 2016 history window): v2 usable, the v3 score was added later -> not usable.
        cve_row("CVE-2012-0003", "2012-03-01", cna="cve@mitre.org", nvd_vector=VECTOR_CRITICAL, nvd_base=9.8,
                nvd_impact=5.9, v2=9.3, products=1, cwe_nvd="CWE-119"),
        # Added to KEV inside the label window -> label 1.
        cve_row("CVE-2024-0004", "2024-02-01", nvd_vector=VECTOR_CRITICAL, nvd_base=8.8, nvd_impact=5.9, products=1),
        # Added to KEV BEFORE the cutoff -> not eligible.
        cve_row("CVE-2023-0005", "2023-06-01", nvd_vector=VECTOR_CRITICAL, nvd_base=9.8, nvd_impact=5.9, products=1),
        # Added to KEV AFTER the label window -> label 0.
        cve_row("CVE-2024-0006", "2024-03-01", nvd_vector=VECTOR_LOCAL, nvd_base=5.5, nvd_impact=3.6, products=1),
        # Published ON the cutoff day -> not eligible (only information before the cutoff counts).
        cve_row("CVE-2024-0007", "2024-07-01", cna_vector=VECTOR_CRITICAL, cna_base=9.8, cna_impact=5.9),
        # No score at all.
        cve_row("CVE-2024-0008", "2024-06-15", description="Unspecified issue."),
    ])
    analysis = pd.DataFrame([
        {"cve_id": "CVE-2023-0001", "initial_analysis_date": pd.Timestamp("2023-01-20"), "details_logged": True,
         "added_cvss3": True, "added_cvss2": False, "added_cpe": True, "added_cwe": True},
        {"cve_id": "CVE-2024-0002", "initial_analysis_date": pd.Timestamp("2024-08-15"), "details_logged": True,
         "added_cvss3": True, "added_cvss2": False, "added_cpe": True, "added_cwe": True},
        {"cve_id": "CVE-2024-0004", "initial_analysis_date": pd.Timestamp("2024-02-10"), "details_logged": True,
         "added_cvss3": True, "added_cvss2": False, "added_cpe": True, "added_cwe": False},
        {"cve_id": "CVE-2023-0005", "initial_analysis_date": pd.Timestamp("2023-06-05"), "details_logged": True,
         "added_cvss3": True, "added_cvss2": False, "added_cpe": True, "added_cwe": False},
        {"cve_id": "CVE-2024-0006", "initial_analysis_date": pd.Timestamp("2024-03-05"), "details_logged": True,
         "added_cvss3": True, "added_cvss2": False, "added_cpe": True, "added_cwe": False},
    ])
    kev = pd.DataFrame([
        {"cve_id": "CVE-2024-0004", "date_added": pd.Timestamp("2024-08-01")},
        {"cve_id": "CVE-2023-0005", "date_added": pd.Timestamp("2024-01-15")},
        {"cve_id": "CVE-2024-0006", "date_added": pd.Timestamp("2024-10-15")},
    ])
    for column, value in (("due_date", pd.NaT), ("vendor_project", "Example"), ("product", "Product"),
                          ("vulnerability_name", "x"), ("known_ransomware_use", False)):
        kev[column] = value
    products = pd.DataFrame([
        {"cve_id": "CVE-2023-0001", "part": "a", "vendor": "acme", "product": "gateway"},
        {"cve_id": "CVE-2024-0002", "part": "a", "vendor": "acme", "product": "gateway"},
        {"cve_id": "CVE-2012-0003", "part": "o", "vendor": "oldcorp", "product": "os"},
        {"cve_id": "CVE-2024-0004", "part": "a", "vendor": "acme", "product": "portal"},
        {"cve_id": "CVE-2023-0005", "part": "a", "vendor": "acme", "product": "gateway"},
        {"cve_id": "CVE-2024-0006", "part": "a", "vendor": "other", "product": "tool"},
    ])
    exploitdb = pd.DataFrame([
        {"cve_id": "CVE-2023-0001", "exploit_id": 1, "exploit_date": pd.Timestamp("2023-03-01"), "type": "remote", "platform": "linux"},
        {"cve_id": "CVE-2024-0004", "exploit_id": 2, "exploit_date": pd.Timestamp("2024-07-20"), "type": "remote", "platform": "linux"},
    ])
    cna_names = pd.DataFrame([{"source_identifier": "psirt@example.com", "cna_name": "Example PSIRT"},
                              {"source_identifier": "cve@mitre.org", "cna_name": "MITRE"}])
    return {"cves": cves, "nvd_analysis": analysis, "kev": kev, "cve_products": products,
            "exploitdb": exploitdb, "cna_names": cna_names}


def make_epss(cve_ids, score=0.1):
    return pd.DataFrame({"cve_id": list(cve_ids), "epss_score": score, "epss_percentile": 0.5})


@pytest.fixture
def config():
    return copy.deepcopy(load_config())


@pytest.fixture
def world():
    return make_world()


def random_model_frame(config, n=400, seed=0, positives=40):
    """A random but schema-correct model input frame (for pipeline tests)."""
    from src.data.feature_engineering import feature_lists

    rng = np.random.default_rng(seed)
    groups = feature_lists(config)
    frame = pd.DataFrame({"cve_id": [f"CVE-2024-{i:05d}" for i in range(n)], "cutoff": CUTOFF})
    for column in groups["numeric"]:
        frame[column] = rng.random(n)
    for column in groups["count"]:
        frame[column] = rng.integers(0, 50, n).astype(float)
    for column in groups["binary"]:
        frame[column] = rng.integers(0, 2, n)
    for column in groups["categorical"]:
        frame[column] = rng.choice(["a", "b", "c"], n)
    labels = np.zeros(n, dtype=int)
    labels[:positives] = 1
    frame["label"] = labels
    frame["epss_score"] = np.clip(frame["epss_score"] + 0.5 * labels, 0, 1)  # a learnable signal
    frame["sample_weight"] = 1.0
    return frame
