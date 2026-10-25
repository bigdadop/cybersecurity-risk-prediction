"""Download the public data sources into data/raw/ (files are cached).

Sources (all public, no login required):
  * NVD CVE JSON 2.0 yearly feeds ............ data/raw/nvd/nvdcve-2.0-YYYY.json.gz
  * NVD source list (CNA names) .............. data/raw/nvd/sources.json
  * NVD change history, "Initial Analysis" ... data/raw/nvd_history/initial_analysis_*.json.gz
  * CISA KEV catalogue ....................... data/raw/kev/known_exploited_vulnerabilities.json
  * FIRST EPSS daily scores (selected days) .. data/raw/epss/epss_scores-YYYY-MM-DD.csv.gz
  * Exploit-DB exploit index (CSV only) ...... data/raw/exploitdb/files_exploits.csv

Usage:
    python -m src.data.download              # download only what is missing
    python -m src.data.download --refresh    # download everything again (new snapshot)
    python -m src.data.download --only kev epss

The first run takes roughly 10-20 minutes, mostly because the NVD API allows only
5 requests per 30 seconds without an API key. Set the environment variable
NVD_API_KEY (free key from nvd.nist.gov) to make the history download faster.

data/raw/manifest.json records the snapshot date, where every file came from,
when it was downloaded and its SHA-256 checksum, so results can be traced back
to the exact data that produced them.
"""

import argparse
import datetime as dt
import gzip
import hashlib
import json
import os
import time

import requests

from src.config import all_cutoffs, load_config, project_path
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)

ALL_SOURCES = ["nvd", "sources", "history", "kev", "epss", "exploitdb"]
MANIFEST_NAME = "manifest.json"


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def utc_now_text():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_of_file(path, decompress=False):
    """SHA-256 of a file; with decompress=True, of the content inside a .gz file."""
    digest = hashlib.sha256()
    opener = gzip.open if decompress else open
    with opener(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest().upper()


def load_manifest(raw_dir):
    path = raw_dir / MANIFEST_NAME
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {"sources": {}}


def save_manifest(raw_dir, manifest):
    manifest["updated_utc"] = utc_now_text()
    path = raw_dir / MANIFEST_NAME
    path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")


def make_session(config):
    session = requests.Session()
    session.headers["User-Agent"] = config["download"]["user_agent"]
    return session


def http_get(session, url, timeout, params=None, headers=None, stream=False, attempts=6, missing_codes=(404,)):
    """GET a URL, retrying on rate limits (403/429), server errors and network errors.

    Status codes in `missing_codes` mean "this file does not exist" and are returned
    to the caller without retrying (the EPSS file server answers 403 for missing days)."""
    last_error = None
    for attempt in range(1, attempts + 1):
        try:
            response = session.get(url, params=params, headers=headers, timeout=timeout, stream=stream)
            if response.status_code == 200 or response.status_code in missing_codes:
                return response  # the caller decides what a missing file means
            last_error = f"HTTP {response.status_code}"
            # NVD answers 403 (or 429) when the rate limit is exceeded.
            wait = 35 if response.status_code in (403, 429) else 10 * attempt
        except requests.RequestException as error:
            last_error = str(error)
            wait = 10 * attempt
        log.warning("Request failed (%s), attempt %d/%d, retrying in %ds: %s", last_error, attempt, attempts, wait, url)
        time.sleep(wait)
    raise RuntimeError(f"Could not download {url} after {attempts} attempts ({last_error})")


def download_to_file(session, url, destination, timeout, missing_codes=(404,)):
    """Stream a URL into a file. Writes to a temporary file first so a broken
    download never leaves a half-written file behind. Returns False if the file
    does not exist on the server."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".part")
    response = http_get(session, url, timeout, stream=True, missing_codes=missing_codes)
    if response.status_code in missing_codes:
        return False
    with open(temporary, "wb") as handle:
        for block in response.iter_content(chunk_size=1024 * 1024):
            handle.write(block)
    temporary.replace(destination)
    return True


# ---------------------------------------------------------------------------
# NVD yearly feeds
# ---------------------------------------------------------------------------
def read_nvd_meta(session, config, year):
    """Each NVD feed has a small .meta file with its size and SHA-256 checksum."""
    url = config["download"]["nvd_feed_url"].format(year=year, ext="meta")
    response = http_get(session, url, config["download"]["request_timeout_seconds"])
    if response.status_code == 404:
        return None
    meta = {}
    for line in response.text.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            meta[key.strip()] = value.strip()
    return meta


def download_nvd_feeds(session, config, raw_dir, manifest, refresh, snapshot_date):
    timeout = config["download"]["request_timeout_seconds"]
    recorded = manifest["sources"].setdefault("nvd_feeds", {})
    for year in range(config["download"]["nvd_first_year"], snapshot_date.year + 1):
        destination = raw_dir / "nvd" / f"nvdcve-2.0-{year}.json.gz"
        if destination.exists() and not refresh and str(year) in recorded:
            log.info("NVD %s feed: using cached copy (downloaded %s)", year, recorded[str(year)]["downloaded_utc"])
            continue
        meta = read_nvd_meta(session, config, year)
        if meta is None:
            log.warning("NVD %s feed: no .meta file found, skipping this year", year)
            continue
        url = config["download"]["nvd_feed_url"].format(year=year, ext="json.gz")
        log.info("NVD %s feed: downloading %.1f MB", year, int(meta.get("gzSize", 0)) / 1e6)
        for attempt in (1, 2):
            download_to_file(session, url, destination, timeout)
            # NVD publishes the SHA-256 of the uncompressed JSON file.
            checksum = sha256_of_file(destination, decompress=True)
            if checksum == meta.get("sha256", "").upper():
                break
            log.warning("NVD %s feed: checksum mismatch on attempt %d (the feed may have been updated "
                        "while downloading)", year, attempt)
        else:
            raise RuntimeError(f"NVD {year} feed failed its checksum twice; please try again later")
        recorded[str(year)] = {
            "url": url,
            "file": str(destination.relative_to(raw_dir)),
            "downloaded_utc": utc_now_text(),
            "nvd_last_modified": meta.get("lastModifiedDate"),
            "sha256_uncompressed": checksum,
        }
        save_manifest(raw_dir, manifest)


def download_nvd_sources(session, config, raw_dir, manifest, refresh):
    """The NVD source list maps CNA identifiers (e.g. psirt@cisco.com) to names."""
    destination = raw_dir / "nvd" / "sources.json"
    if destination.exists() and not refresh:
        log.info("NVD source list: using cached copy")
        return
    url = "https://services.nvd.nist.gov/rest/json/source/2.0"
    sources, start = [], 0
    while True:
        response = http_get(session, url, config["download"]["request_timeout_seconds"],
                            params={"resultsPerPage": 1000, "startIndex": start}, headers=nvd_api_headers())
        page = response.json()
        sources.extend(page.get("sources", []))
        start += page.get("resultsPerPage", 0)
        if start >= page.get("totalResults", 0) or page.get("resultsPerPage", 0) == 0:
            break
        time.sleep(nvd_api_pause())
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps({"sources": sources}), encoding="utf-8")
    manifest["sources"]["nvd_sources"] = {"url": url, "file": "nvd/sources.json",
                                          "downloaded_utc": utc_now_text(), "count": len(sources)}
    save_manifest(raw_dir, manifest)
    log.info("NVD source list: %d sources saved", len(sources))


# ---------------------------------------------------------------------------
# NVD change history ("Initial Analysis" events)
# ---------------------------------------------------------------------------
def nvd_api_headers():
    key = os.environ.get("NVD_API_KEY", "").strip()
    return {"apiKey": key} if key else {}


def nvd_api_pause():
    # NVD asks clients to wait about 6 seconds between requests without a key.
    return 1.0 if nvd_api_headers() else 6.5


def summarise_history_event(change):
    """Keep only what we need from one 'Initial Analysis' event: the CVE, the date and
    WHICH kinds of data NVD added in that analysis (CVSS v3, CVSS v2, CPE, CWE).
    Events from before about 2017 have no detail list ('details_logged' is False)."""
    details = change.get("details", [])
    added = {d.get("type", "") for d in details if d.get("action") == "Added"}
    return {
        "cve_id": change["cveId"],
        "created": change["created"],
        "details_logged": bool(details),
        "added_cvss3": any(kind.startswith("CVSS V3") for kind in added),
        "added_cvss2": "CVSS V2" in added,
        "added_cpe": "CPE Configuration" in added,
        "added_cwe": "CWE" in added,
    }


def history_windows(start_date, end_date, window_days):
    """Split [start_date, end_date) into consecutive windows of at most window_days."""
    windows, current = [], start_date
    while current < end_date:
        window_end = min(current + dt.timedelta(days=window_days), end_date)
        windows.append((current, window_end))
        current = window_end
    return windows


def download_nvd_history(session, config, raw_dir, manifest, refresh, snapshot_date):
    settings = config["download"]
    start = dt.date.fromisoformat(settings["nvd_history_start"])
    folder = raw_dir / "nvd_history"
    folder.mkdir(parents=True, exist_ok=True)
    recorded = manifest["sources"].setdefault("nvd_history", {"url": settings["nvd_history_url"],
                                                              "event": "Initial Analysis", "windows": {}})
    for window_start, window_end in history_windows(start, snapshot_date, settings["nvd_history_window_days"]):
        destination = folder / f"initial_analysis_{window_start:%Y%m%d}.json.gz"
        previous = recorded["windows"].get(window_start.isoformat())
        if destination.exists() and not refresh and previous and previous["end"] >= window_end.isoformat():
            continue
        events, index, total = [], 0, None
        while total is None or index < total:
            params = {
                "eventName": "Initial Analysis",
                "changeStartDate": f"{window_start:%Y-%m-%d}T00:00:00.000",
                "changeEndDate": f"{window_end:%Y-%m-%d}T00:00:00.000",
                "resultsPerPage": settings["nvd_history_page_size"],
                "startIndex": index,
            }
            response = http_get(session, settings["nvd_history_url"], settings["request_timeout_seconds"],
                                params=params, headers=nvd_api_headers())
            page = response.json()
            total = page.get("totalResults", 0)
            for item in page.get("cveChanges", []):
                events.append(summarise_history_event(item["change"]))
            returned = page.get("resultsPerPage", 0)
            index += returned
            time.sleep(nvd_api_pause())
            if returned == 0:
                break
        with gzip.open(destination, "wt", encoding="utf-8") as handle:
            json.dump({"start": window_start.isoformat(), "end": window_end.isoformat(), "events": events}, handle)
        recorded["windows"][window_start.isoformat()] = {"end": window_end.isoformat(), "events": len(events),
                                                         "downloaded_utc": utc_now_text()}
        save_manifest(raw_dir, manifest)
        log.info("NVD history %s..%s: %d Initial Analysis events", window_start, window_end, len(events))


# ---------------------------------------------------------------------------
# CISA KEV, EPSS and Exploit-DB
# ---------------------------------------------------------------------------
def download_kev(session, config, raw_dir, manifest, refresh):
    destination = raw_dir / "kev" / "known_exploited_vulnerabilities.json"
    if destination.exists() and not refresh:
        log.info("CISA KEV: using cached copy (catalogue %s)", manifest["sources"].get("kev", {}).get("catalog_version"))
        return
    url = config["download"]["kev_url"]
    download_to_file(session, url, destination, config["download"]["request_timeout_seconds"])
    catalogue = json.loads(destination.read_text(encoding="utf-8"))
    manifest["sources"]["kev"] = {
        "url": url,
        "file": "kev/known_exploited_vulnerabilities.json",
        "downloaded_utc": utc_now_text(),
        "catalog_version": catalogue.get("catalogVersion"),
        "date_released": catalogue.get("dateReleased"),
        "count": catalogue.get("count"),
        "sha256": sha256_of_file(destination),
    }
    save_manifest(raw_dir, manifest)
    log.info("CISA KEV: catalogue %s with %s entries", catalogue.get("catalogVersion"), catalogue.get("count"))


def epss_dates_needed(config, snapshot_date):
    """EPSS files needed: the day before every cutoff (score 'as of' the cutoff) and
    31 days before it (to measure the 30-day change), for all cutoffs and scoring dates."""
    cutoffs = [c.date() for split in all_cutoffs(config).values() for c in split]
    for name, value in config["risk_scoring"]["scoring_dates"].items():
        cutoffs.append(snapshot_date if value == "latest" else dt.date.fromisoformat(value))
    needed = set()
    for cutoff in cutoffs:
        needed.add(cutoff - dt.timedelta(days=1))
        needed.add(cutoff - dt.timedelta(days=31))
    return sorted(needed)


def download_epss(session, config, raw_dir, manifest, refresh, snapshot_date):
    folder = raw_dir / "epss"
    recorded = manifest["sources"].setdefault("epss", {"url": config["download"]["epss_url"], "files": {}})
    timeout = config["download"]["request_timeout_seconds"]
    for wanted in epss_dates_needed(config, snapshot_date):
        previous = recorded["files"].get(wanted.isoformat())
        if previous and (folder / previous["file"]).exists() and not refresh:
            continue
        # If a day is missing on the server, fall back to the closest earlier day
        # (never a later one, which would leak future information).
        for days_back in range(0, 6):
            actual = wanted - dt.timedelta(days=days_back)
            name = f"epss_scores-{actual.isoformat()}.csv.gz"
            url = config["download"]["epss_url"].format(date=actual.isoformat())
            if (folder / name).exists() and not refresh:
                found = True
            else:
                found = download_to_file(session, url, folder / name, timeout, missing_codes=(403, 404))
                if not found:
                    log.warning("EPSS file for %s is not on the server; trying the day before", actual)
            if found:
                with gzip.open(folder / name, "rt", encoding="utf-8") as handle:
                    first_line = handle.readline().strip()
                recorded["files"][wanted.isoformat()] = {
                    "file": name, "actual_date": actual.isoformat(), "downloaded_utc": utc_now_text(),
                    "model_line": first_line if first_line.startswith("#") else "",
                }
                break
        else:
            raise RuntimeError(f"No EPSS file found for {wanted} or the 5 days before it")
        save_manifest(raw_dir, manifest)
    log.info("EPSS: %d daily files available", len(recorded["files"]))


def download_exploitdb(session, config, raw_dir, manifest, refresh):
    destination = raw_dir / "exploitdb" / "files_exploits.csv"
    if destination.exists() and not refresh:
        log.info("Exploit-DB index: using cached copy")
        return
    url = config["download"]["exploitdb_url"]
    download_to_file(session, url, destination, config["download"]["request_timeout_seconds"])
    manifest["sources"]["exploitdb"] = {"url": url, "file": "exploitdb/files_exploits.csv",
                                        "downloaded_utc": utc_now_text(), "sha256": sha256_of_file(destination)}
    save_manifest(raw_dir, manifest)
    log.info("Exploit-DB index: %.1f MB downloaded", destination.stat().st_size / 1e6)


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------
def snapshot_date_from_manifest(manifest):
    return dt.date.fromisoformat(manifest["snapshot_date"])


def run_download(config, sources=None, refresh=False):
    raw_dir = project_path(config, "raw")
    raw_dir.mkdir(parents=True, exist_ok=True)
    manifest = load_manifest(raw_dir)
    # The snapshot date is fixed the first time data is downloaded, so that later
    # runs (for example after an interrupted download) stay consistent.
    if refresh or "snapshot_date" not in manifest:
        manifest = {"sources": {}} if refresh else manifest
        manifest["snapshot_date"] = dt.datetime.now(dt.timezone.utc).date().isoformat()
        save_manifest(raw_dir, manifest)
    snapshot_date = snapshot_date_from_manifest(manifest)
    log.info("Data snapshot date: %s (information dated before this day is used)", snapshot_date)

    session = make_session(config)
    sources = sources or ALL_SOURCES
    if "kev" in sources:
        download_kev(session, config, raw_dir, manifest, refresh)
    if "exploitdb" in sources:
        download_exploitdb(session, config, raw_dir, manifest, refresh)
    if "epss" in sources:
        download_epss(session, config, raw_dir, manifest, refresh, snapshot_date)
    if "nvd" in sources:
        download_nvd_feeds(session, config, raw_dir, manifest, refresh, snapshot_date)
    if "sources" in sources:
        download_nvd_sources(session, config, raw_dir, manifest, refresh)
    if "history" in sources:
        download_nvd_history(session, config, raw_dir, manifest, refresh, snapshot_date)
    save_manifest(raw_dir, manifest)
    log.info("Download finished. Manifest: %s", raw_dir / MANIFEST_NAME)
    return manifest


def main():
    parser = argparse.ArgumentParser(description="Download the public security datasets.")
    parser.add_argument("--refresh", action="store_true", help="download everything again (new snapshot date)")
    parser.add_argument("--only", nargs="+", choices=ALL_SOURCES, help="download only these sources")
    parser.add_argument("--config", help="path to an alternative config file")
    args = parser.parse_args()
    setup_logging()
    run_download(load_config(args.config), sources=args.only, refresh=args.refresh)


if __name__ == "__main__":
    main()
