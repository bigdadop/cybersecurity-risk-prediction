"""Turn the raw downloads (data/raw) into tidy tables (data/interim/*.parquet).

Output tables:
  cves.parquet              one row per CVE: dates, CNA, description, CWE, CVSS scores
  cve_products.parquet      one row per (CVE, vendor, product) from NVD's CPE data
  nvd_analysis.parquet      the date NVD first analysed each CVE ("Initial Analysis")
  kev.parquet               CISA KEV catalogue entries
  exploitdb.parquet         one row per (CVE, public exploit) with the exploit's date
  cna_names.parquet         CNA identifier -> organisation name

Run:  python -m src.data.ingest

Important: NVD records also contain CISA KEV fields (cisaExploitAdd, ...). They are
information about the label, so we keep only a yes/no flag for a leakage audit and
never use them as features.
"""

import gzip
import json
import re

import ijson
import pandas as pd

from src.config import load_config, project_path
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)

NVD_SOURCE = "nvd@nist.gov"
CVE_ID_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")


# ---------------------------------------------------------------------------
# NVD CVE records
# ---------------------------------------------------------------------------
def pick_cvss3(metrics, source):
    """Return the CVSS v3.1 (or else v3.0) metric published by `source`, if any."""
    for key in ("cvssMetricV31", "cvssMetricV30"):
        for metric in metrics.get(key, []):
            if metric.get("source") == source:
                return metric
    return None


def english_text(entries):
    for entry in entries or []:
        if entry.get("lang") == "en":
            return entry.get("value", "")
    return ""


def first_cwe(weaknesses, source):
    for weakness in weaknesses or []:
        if weakness.get("source") == source:
            for description in weakness.get("description", []):
                value = description.get("value", "")
                if value:
                    return value
    return None


def vulnerable_products(configurations):
    """(part, vendor, product) for every vulnerable CPE in NVD's configurations."""
    products = set()
    for configuration in configurations or []:
        for node in configuration.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable"):
                    continue
                parts = match.get("criteria", "").split(":")
                # cpe:2.3:<part>:<vendor>:<product>:<version>:...
                if len(parts) > 4:
                    products.add((parts[2], parts[3], parts[4]))
    return products


def parse_cve(cve):
    """Extract the fields we need from one NVD CVE record into a flat dictionary."""
    metrics = cve.get("metrics", {})
    cna = cve.get("sourceIdentifier", "")
    row = {
        "cve_id": cve["id"],
        "source_identifier": cna,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "vuln_status": cve.get("vulnStatus"),
        "description": english_text(cve.get("descriptions")),
        "cwe_nvd": first_cwe(cve.get("weaknesses"), NVD_SOURCE),
        "cwe_cna": first_cwe(cve.get("weaknesses"), cna),
        "n_references": len(cve.get("references", [])),
        # Leakage audit only (this field exists because the CVE is in KEV).
        "has_cisa_kev_fields": "cisaExploitAdd" in cve,
    }
    for prefix, source in (("nvd", NVD_SOURCE), ("cna", cna)):
        metric = pick_cvss3(metrics, source)
        data = metric.get("cvssData", {}) if metric else {}
        row[f"{prefix}_cvss3_vector"] = data.get("vectorString")
        row[f"{prefix}_cvss3_base"] = data.get("baseScore")
        row[f"{prefix}_cvss3_exploitability"] = metric.get("exploitabilityScore") if metric else None
        row[f"{prefix}_cvss3_impact"] = metric.get("impactScore") if metric else None
    # CVSS v2 was only ever published by NVD (older CVEs often have nothing else).
    v2 = [m for m in metrics.get("cvssMetricV2", []) if m.get("source") == NVD_SOURCE]
    row["nvd_cvss2_base"] = v2[0]["cvssData"].get("baseScore") if v2 else None
    # CVSS v4.0 is kept for the data-coverage report only.
    v4 = metrics.get("cvssMetricV40", [])
    row["cvss4_base"] = v4[0]["cvssData"].get("baseScore") if v4 else None
    return row


def read_nvd_feed(path):
    """Stream one yearly feed (some are ~500 MB uncompressed) without loading it all."""
    rows, products = [], []
    with gzip.open(path, "rb") as handle:
        for item in ijson.items(handle, "vulnerabilities.item", use_float=True):
            cve = item["cve"]
            rows.append(parse_cve(cve))
            for part, vendor, product in vulnerable_products(cve.get("configurations")):
                products.append((cve["id"], part, vendor, product))
    return rows, products


def ingest_nvd(raw_dir):
    feeds = sorted((raw_dir / "nvd").glob("nvdcve-2.0-*.json.gz"))
    if not feeds:
        raise FileNotFoundError("No NVD feeds in data/raw/nvd. Run: python -m src.data.download")
    all_rows, all_products = [], []
    for feed in feeds:
        rows, products = read_nvd_feed(feed)
        log.info("Parsed %-28s %7d CVEs", feed.name, len(rows))
        all_rows.extend(rows)
        all_products.extend(products)

    cves = pd.DataFrame(all_rows)
    cves["published"] = pd.to_datetime(cves["published"]).dt.normalize()
    cves["last_modified"] = pd.to_datetime(cves["last_modified"]).dt.normalize()
    before = len(cves)
    cves = cves.drop_duplicates("cve_id", keep="last")
    rejected = cves["vuln_status"].eq("Rejected")
    log.info("NVD: %d records, %d duplicates removed, %d rejected CVEs removed",
             before, before - len(cves), int(rejected.sum()))
    cves = cves[~rejected].sort_values("cve_id").reset_index(drop=True)

    products = pd.DataFrame(all_products, columns=["cve_id", "part", "vendor", "product"]).drop_duplicates()
    products = products[products["cve_id"].isin(cves["cve_id"])].reset_index(drop=True)
    cves["n_products"] = cves["cve_id"].map(products.groupby("cve_id").size()).fillna(0).astype(int)
    return cves, products


def ingest_cna_names(raw_dir):
    path = raw_dir / "nvd" / "sources.json"
    if not path.exists():
        log.warning("NVD source list missing; CNA names will be shown as raw identifiers")
        return pd.DataFrame(columns=["source_identifier", "cna_name"])
    rows = []
    for source in json.loads(path.read_text(encoding="utf-8"))["sources"]:
        for identifier in source.get("sourceIdentifiers", []):
            rows.append({"source_identifier": identifier, "cna_name": source.get("name", identifier)})
    return pd.DataFrame(rows).drop_duplicates("source_identifier")


# ---------------------------------------------------------------------------
# NVD analysis dates
# ---------------------------------------------------------------------------
def ingest_analysis_dates(raw_dir):
    """The first 'Initial Analysis' event per CVE: its date and which kinds of data
    (CVSS v3, CVSS v2, CPE products, CWE) NVD added in that analysis."""
    events = []
    for path in sorted((raw_dir / "nvd_history").glob("initial_analysis_*.json.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            events.extend(json.load(handle)["events"])
    if not events:
        raise FileNotFoundError("No NVD history files in data/raw/nvd_history. Run the download step.")
    frame = pd.DataFrame(events)
    frame["created"] = pd.to_datetime(frame["created"])
    # A few CVEs were analysed twice (for example after being un-rejected): keep the first.
    frame = frame.sort_values("created").drop_duplicates("cve_id", keep="first")
    frame["initial_analysis_date"] = frame["created"].dt.normalize()
    columns = ["cve_id", "initial_analysis_date", "details_logged", "added_cvss3", "added_cvss2", "added_cpe", "added_cwe"]
    return frame[columns].reset_index(drop=True)


# ---------------------------------------------------------------------------
# CISA KEV
# ---------------------------------------------------------------------------
def ingest_kev(raw_dir):
    path = raw_dir / "kev" / "known_exploited_vulnerabilities.json"
    catalogue = json.loads(path.read_text(encoding="utf-8"))
    kev = pd.DataFrame(catalogue["vulnerabilities"]).rename(columns={
        "cveID": "cve_id", "dateAdded": "date_added", "vendorProject": "vendor_project",
        "vulnerabilityName": "vulnerability_name", "dueDate": "due_date",
        "knownRansomwareCampaignUse": "ransomware_use"})
    kev["date_added"] = pd.to_datetime(kev["date_added"])
    kev["due_date"] = pd.to_datetime(kev["due_date"], errors="coerce")
    kev["known_ransomware_use"] = kev["ransomware_use"].eq("Known")
    keep = ["cve_id", "date_added", "due_date", "vendor_project", "product", "vulnerability_name", "known_ransomware_use"]
    kev = kev[keep].sort_values("date_added").drop_duplicates("cve_id", keep="first").reset_index(drop=True)
    return kev, catalogue.get("catalogVersion")


# ---------------------------------------------------------------------------
# Exploit-DB
# ---------------------------------------------------------------------------
def ingest_exploitdb(raw_dir):
    """One row per (CVE, exploit). The exploit counts as public from the later of its
    'published' and 'added' dates, which is the conservative choice for avoiding leakage."""
    path = raw_dir / "exploitdb" / "files_exploits.csv"
    edb = pd.read_csv(path, usecols=["id", "date_published", "date_added", "codes", "type", "platform"],
                      dtype={"codes": "string"}, keep_default_na=True)
    published = pd.to_datetime(edb["date_published"], errors="coerce")
    added = pd.to_datetime(edb["date_added"], errors="coerce")
    edb["exploit_date"] = pd.concat([published, added], axis=1).max(axis=1)
    edb["cve_id"] = edb["codes"].fillna("").str.findall(CVE_ID_PATTERN)
    edb = edb.explode("cve_id").dropna(subset=["cve_id", "exploit_date"])
    edb = edb.rename(columns={"id": "exploit_id"})[["cve_id", "exploit_id", "exploit_date", "type", "platform"]]
    return edb.drop_duplicates(["cve_id", "exploit_id"]).reset_index(drop=True)


# ---------------------------------------------------------------------------
# EPSS (read on demand, one day at a time)
# ---------------------------------------------------------------------------
def load_epss(raw_dir, manifest, wanted_date):
    """Return the EPSS scores published for `wanted_date` (cve_id, epss_score, epss_percentile).

    The manifest says which file was actually downloaded for that day (an earlier
    day is used if the exact day was missing on the server)."""
    entry = manifest["sources"]["epss"]["files"].get(pd.Timestamp(wanted_date).date().isoformat())
    if entry is None:
        raise FileNotFoundError(f"No EPSS file was downloaded for {wanted_date:%Y-%m-%d}; run the download step")
    frame = pd.read_csv(raw_dir / "epss" / entry["file"], comment="#")
    frame = frame.rename(columns={"cve": "cve_id", "epss": "epss_score", "percentile": "epss_percentile"})
    if "epss_percentile" not in frame.columns:  # the very first EPSS files had no percentile
        frame["epss_percentile"] = frame["epss_score"].rank(pct=True)
    return frame[["cve_id", "epss_score", "epss_percentile"]].drop_duplicates("cve_id")


def load_manifest(config):
    path = project_path(config, "raw") / "manifest.json"
    if not path.exists():
        raise FileNotFoundError("data/raw/manifest.json not found. Run: python -m src.data.download")
    return json.loads(path.read_text(encoding="utf-8"))


def load_interim_tables(config):
    """Load every interim table into a dictionary (used by later pipeline stages)."""
    folder = project_path(config, "interim")
    names = ["cves", "cve_products", "nvd_analysis", "kev", "exploitdb", "cna_names"]
    missing = [name for name in names if not (folder / f"{name}.parquet").exists()]
    if missing:
        raise FileNotFoundError(f"Missing interim tables {missing}. Run: python -m src.data.ingest")
    return {name: pd.read_parquet(folder / f"{name}.parquet") for name in names}


def run_ingest(config):
    raw_dir = project_path(config, "raw")
    interim = project_path(config, "interim")
    interim.mkdir(parents=True, exist_ok=True)

    cves, products = ingest_nvd(raw_dir)
    analysis = ingest_analysis_dates(raw_dir)
    kev, catalog_version = ingest_kev(raw_dir)
    exploitdb = ingest_exploitdb(raw_dir)
    cna_names = ingest_cna_names(raw_dir)

    cves.to_parquet(interim / "cves.parquet", index=False)
    products.to_parquet(interim / "cve_products.parquet", index=False)
    analysis.to_parquet(interim / "nvd_analysis.parquet", index=False)
    kev.to_parquet(interim / "kev.parquet", index=False)
    exploitdb.to_parquet(interim / "exploitdb.parquet", index=False)
    cna_names.to_parquet(interim / "cna_names.parquet", index=False)

    log.info("Saved: %d CVEs, %d CVE-product links, %d analysis dates, %d KEV entries (catalogue %s), "
             "%d CVE-exploit links, %d CNA names", len(cves), len(products), len(analysis), len(kev),
             catalog_version, len(exploitdb), len(cna_names))
    return {"cves": cves, "cve_products": products, "nvd_analysis": analysis, "kev": kev,
            "exploitdb": exploitdb, "cna_names": cna_names}


def main():
    setup_logging()
    run_ingest(load_config())


if __name__ == "__main__":
    main()
