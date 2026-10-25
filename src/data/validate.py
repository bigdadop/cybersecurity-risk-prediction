"""Schema and data-quality checks.

Every check returns a list of problems (plain sentences). `raise_if_problems` turns
them into one DataValidationError that names the table, the column and how many
rows are affected, so a broken download or a code change is caught early instead of
silently producing wrong results.

Run:  python -m src.data.validate      (checks the interim tables, writes a quality report)
"""

import json
import re

import numpy as np
import pandas as pd

from src.config import load_config, project_path
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


class DataValidationError(ValueError):
    """Raised when a table does not match the expected schema or value ranges."""


def raise_if_problems(table_name, problems):
    if problems:
        bullet_list = "\n  - ".join(problems)
        raise DataValidationError(f"Table '{table_name}' failed validation:\n  - {bullet_list}")


def missing_columns(frame, required):
    return [f"missing required column '{c}'" for c in required if c not in frame.columns]


def check_range(frame, column, low, high):
    """Values outside [low, high] (missing values are allowed)."""
    if column not in frame.columns:
        return []
    values = pd.to_numeric(frame[column], errors="coerce")
    bad = values.notna() & ((values < low) | (values > high))
    return [f"{int(bad.sum())} rows have '{column}' outside [{low}, {high}]"] if bad.any() else []


def check_ids(frame, column="cve_id", unique=True):
    problems = []
    if column not in frame.columns:
        return problems
    ids = frame[column].astype("string")
    if ids.isna().any():
        problems.append(f"{int(ids.isna().sum())} rows have no '{column}'")
    bad = ~ids.fillna("").str.match(CVE_ID)
    if bad.any():
        problems.append(f"{int(bad.sum())} rows have a malformed '{column}', e.g. {ids[bad].iloc[0]!r}")
    if unique and ids.duplicated().any():
        problems.append(f"{int(ids.duplicated().sum())} duplicate values in '{column}'")
    return problems


# ---------------------------------------------------------------------------
# Interim tables
# ---------------------------------------------------------------------------
def validate_cves(cves):
    required = ["cve_id", "source_identifier", "published", "vuln_status", "description",
                "nvd_cvss3_base", "nvd_cvss3_impact", "cna_cvss3_base", "nvd_cvss2_base", "n_products"]
    problems = missing_columns(cves, required)
    if problems:
        return problems
    problems += check_ids(cves)
    if cves["published"].isna().any():
        problems.append(f"{int(cves['published'].isna().sum())} CVEs have no publication date")
    if cves["vuln_status"].eq("Rejected").any():
        problems.append("rejected CVEs are still present")
    for column in ("nvd_cvss3_base", "cna_cvss3_base", "nvd_cvss2_base"):
        problems += check_range(cves, column, 0, 10)
    for column in ("nvd_cvss3_impact", "cna_cvss3_impact"):
        problems += check_range(cves, column, 0, 6.1)
    return problems


def validate_kev(kev, snapshot_date=None):
    problems = missing_columns(kev, ["cve_id", "date_added", "vendor_project", "product"])
    if problems:
        return problems
    problems += check_ids(kev)
    if kev["date_added"].isna().any():
        problems.append(f"{int(kev['date_added'].isna().sum())} KEV entries have no date_added")
    if (kev["date_added"] < pd.Timestamp("2021-11-01")).any():
        problems.append("KEV entries dated before the catalogue started (Nov 2021)")
    if snapshot_date is not None and (kev["date_added"] > pd.Timestamp(snapshot_date)).any():
        problems.append("KEV entries dated after the data snapshot")
    return problems


def validate_analysis(analysis):
    problems = missing_columns(analysis, ["cve_id", "initial_analysis_date", "details_logged", "added_cvss3"])
    if problems:
        return problems
    problems += check_ids(analysis)
    if analysis["initial_analysis_date"].isna().any():
        problems.append("analysis events without a date")
    return problems


def validate_exploitdb(exploitdb):
    problems = missing_columns(exploitdb, ["cve_id", "exploit_id", "exploit_date"])
    if problems:
        return problems
    problems += check_ids(exploitdb, unique=False)
    if exploitdb.duplicated(["cve_id", "exploit_id"]).any():
        problems.append("duplicate (cve_id, exploit_id) pairs")
    return problems


def validate_epss_frame(epss):
    problems = missing_columns(epss, ["cve_id", "epss_score", "epss_percentile"])
    if problems:
        return problems
    problems += check_ids(epss)
    problems += check_range(epss, "epss_score", 0, 1)
    problems += check_range(epss, "epss_percentile", 0, 1)
    return problems


def validate_interim_tables(tables, snapshot_date=None):
    """Validate all interim tables; raises DataValidationError on the first bad table."""
    raise_if_problems("cves", validate_cves(tables["cves"]))
    raise_if_problems("kev", validate_kev(tables["kev"], snapshot_date))
    raise_if_problems("nvd_analysis", validate_analysis(tables["nvd_analysis"]))
    raise_if_problems("exploitdb", validate_exploitdb(tables["exploitdb"]))
    unknown_products = ~tables["cve_products"]["cve_id"].isin(tables["cves"]["cve_id"])
    if unknown_products.any():
        raise_if_problems("cve_products", [f"{int(unknown_products.sum())} rows refer to unknown CVEs"])


# ---------------------------------------------------------------------------
# Model input frames (one row per CVE per cutoff)
# ---------------------------------------------------------------------------
def validate_model_frame(frame, config, require_label=True):
    """Check a feature table before training or prediction (same schema both times)."""
    from src.data.feature_engineering import all_feature_names, feature_lists

    problems = missing_columns(frame, ["cve_id", "cutoff"] + all_feature_names(config))
    if require_label:
        problems += missing_columns(frame, ["label"])
    if not problems:
        if frame.duplicated(["cve_id", "cutoff"]).any():
            problems.append(f"{int(frame.duplicated(['cve_id', 'cutoff']).sum())} duplicate (cve_id, cutoff) rows")
        groups = feature_lists(config)
        for column in groups["numeric"] + groups["count"] + groups["binary"]:
            values = pd.to_numeric(frame[column], errors="coerce")
            if np.isinf(values).any():
                problems.append(f"'{column}' contains infinite values")
            if values.isna().sum() > frame[column].isna().sum():
                problems.append(f"'{column}' contains non-numeric values")
        for column in groups["binary"]:
            if not frame[column].dropna().isin([0, 1]).all():
                problems.append(f"binary feature '{column}' has values other than 0/1")
        for column in groups["count"]:
            if (pd.to_numeric(frame[column], errors="coerce") < 0).any():
                problems.append(f"count feature '{column}' has negative values")
        if (frame["age_days"] < 0).any():
            problems.append("negative CVE age: a CVE published after the cutoff was included")
        if require_label and not frame["label"].dropna().isin([0, 1]).all():
            problems.append("label has values other than 0/1")
        problems += check_range(frame, "epss_score", 0, 1)
    raise_if_problems("model input", problems)


# ---------------------------------------------------------------------------
# Data quality report (shown on the dashboard's Data & Methodology page)
# ---------------------------------------------------------------------------
def data_quality_report(tables, manifest):
    cves = tables["cves"]
    total = len(cves)

    def share(mask):
        return round(float(mask.mean()) * 100, 2) if total else 0.0

    analysed = cves["cve_id"].isin(tables["nvd_analysis"]["cve_id"])
    report = {
        "snapshot_date": manifest.get("snapshot_date"),
        "kev_catalog_version": manifest["sources"].get("kev", {}).get("catalog_version"),
        "cve_count": total,
        "published_range": [f"{cves['published'].min():%Y-%m-%d}", f"{cves['published'].max():%Y-%m-%d}"],
        "kev_count": len(tables["kev"]),
        "kev_date_range": [f"{tables['kev']['date_added'].min():%Y-%m-%d}", f"{tables['kev']['date_added'].max():%Y-%m-%d}"],
        "kev_not_in_nvd": int((~tables["kev"]["cve_id"].isin(cves["cve_id"])).sum()),
        "exploitdb_cves": int(tables["exploitdb"]["cve_id"].nunique()),
        "coverage_percent": {
            "NVD CVSS v3.x score (current snapshot)": share(cves["nvd_cvss3_base"].notna()),
            "CNA CVSS v3.x score": share(cves["cna_cvss3_base"].notna()),
            "Any CVSS v3.x score": share(cves["nvd_cvss3_base"].notna() | cves["cna_cvss3_base"].notna()),
            "NVD CVSS v2 score": share(cves["nvd_cvss2_base"].notna()),
            "CVSS v4.0 score": share(cves["cvss4_base"].notna()),
            "NVD CPE product data": share(cves["n_products"] > 0),
            "NVD CWE": share(cves["cwe_nvd"].notna()),
            "Initial Analysis event since 2016": share(analysed),
            "Exploit-DB exploit (any date)": share(cves["cve_id"].isin(tables["exploitdb"]["cve_id"])),
            "In CISA KEV": share(cves["cve_id"].isin(tables["kev"]["cve_id"])),
        },
        "vuln_status_counts": cves["vuln_status"].value_counts().to_dict(),
        "cves_per_year": cves["published"].dt.year.value_counts().sort_index().astype(int).to_dict(),
        "kev_added_per_year": tables["kev"]["date_added"].dt.year.value_counts().sort_index().astype(int).to_dict(),
    }
    report["cves_per_year"] = {str(k): v for k, v in report["cves_per_year"].items()}
    report["kev_added_per_year"] = {str(k): v for k, v in report["kev_added_per_year"].items()}
    return report


def leakage_audit(tables, history_start="2016-01-01"):
    """Measure the leakage paths the feature rules guard against (reported, not fixed here).

    1. NVD re-analysis: a CVSS v3 score present TODAY on an old CVE, but not added by
       NVD's first analysis, was added later - often right after the CVE entered KEV.
    2. Analysis timing: KEV CVEs that NVD analysed only AFTER CISA listed them."""
    cves = tables["cves"].merge(tables["nvd_analysis"], on="cve_id", how="left")
    kev = tables["kev"][["cve_id", "date_added"]]
    cves = cves.merge(kev, on="cve_id", how="left")
    cves["in_kev"] = cves["date_added"].notna()
    logged = cves["details_logged"].fillna(False).astype(bool)
    added_v3 = cves["added_cvss3"].fillna(False).astype(bool)
    v3_later = cves["nvd_cvss3_base"].notna() & ~(cves["initial_analysis_date"].notna() & (added_v3 | ~logged))
    old = cves["published"] < pd.Timestamp(history_start)
    audit = {"reanalysis_v3_old_cves": {
        "description": f"CVEs published before {history_start} that have an NVD CVSS v3 score today which NVD's first "
                       "analysis did not add (so it was added later at an unknown date)",
        "kev_cves": int((old & cves["in_kev"]).sum()),
        "kev_share_with_later_v3": round(float(v3_later[old & cves["in_kev"]].mean()), 4),
        "non_kev_cves": int((old & ~cves["in_kev"]).sum()),
        "non_kev_share_with_later_v3": round(float(v3_later[old & ~cves["in_kev"]].mean()), 4)}}
    analysed = cves[cves["in_kev"] & cves["initial_analysis_date"].notna()]
    after = analysed["initial_analysis_date"] > analysed["date_added"]
    by_year = analysed.assign(after=after).groupby(analysed["date_added"].dt.year)["after"].mean().round(4)
    audit["analysis_after_kev_listing"] = {
        "description": "KEV CVEs whose first NVD analysis happened after CISA added them to KEV",
        "kev_cves_with_analysis_event": int(len(analysed)), "analysed_after_listing": int(after.sum()),
        "share_by_listing_year": {str(year): float(value) for year, value in by_year.items()}}
    audit["how_the_pipeline_handles_it"] = (
        "NVD CVSS v3 is used only if NVD's Initial Analysis (before the cutoff) added it; NVD CVSS v2, CWE and "
        "product data only from the Initial Analysis date (or, for CVEs published before the history window, from "
        "publication). CNA scores are used from publication. Fields NVD copies from KEV are never features.")
    return audit


def write_data_snapshot(config, manifest):
    """Copy of data/raw/manifest.json (snapshot date, sources, checksums) stored with the results,
    so the dashboard can show which data produced them even where data/raw is not present."""
    path = project_path(config, "artifacts") / "data_snapshot.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    return path


def run_validation(config):
    from src.data.ingest import load_interim_tables, load_manifest

    tables = load_interim_tables(config)
    manifest = load_manifest(config)
    validate_interim_tables(tables, manifest.get("snapshot_date"))
    report = data_quality_report(tables, manifest)
    out = project_path(config, "artifacts") / "data_quality.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    audit = leakage_audit(tables, config["download"]["nvd_history_start"])
    (out.parent / "leakage_audit.json").write_text(json.dumps(audit, indent=2), encoding="utf-8")
    write_data_snapshot(config, manifest)
    log.info("All interim tables passed validation. Quality report: %s", out)
    log.info("Leakage audit: %.0f%% of old KEV CVEs vs %.1f%% of other old CVEs have a v3 score NVD added later",
             100 * audit["reanalysis_v3_old_cves"]["kev_share_with_later_v3"],
             100 * audit["reanalysis_v3_old_cves"]["non_kev_share_with_later_v3"])
    return report


def main():
    setup_logging()
    run_validation(load_config())


if __name__ == "__main__":
    main()
