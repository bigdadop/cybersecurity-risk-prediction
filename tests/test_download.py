"""Offline checks of the download helpers (no network access needed)."""

import datetime as dt
import gzip

from src.data.download import epss_dates_needed, history_windows, sha256_of_file, summarise_history_event


def test_history_windows_cover_the_period_without_gaps():
    start, end = dt.date(2021, 1, 1), dt.date(2021, 12, 31)
    windows = history_windows(start, end, 120)
    assert windows[0][0] == start and windows[-1][1] == end
    assert all(a[1] == b[0] for a, b in zip(windows, windows[1:]))  # consecutive, no gaps or overlaps
    assert all((w[1] - w[0]).days <= 120 for w in windows)  # the NVD API limit


def test_epss_files_are_from_before_each_cutoff(config):
    snapshot = dt.date(2026, 10, 25)
    dates = epss_dates_needed(config, snapshot)
    assert dt.date(2021, 12, 31) in dates  # the day before the first cutoff (2022-01-01)
    assert dt.date(2021, 12, 1) in dates  # 31 days before it (30-day change feature)
    assert dt.date(2026, 10, 24) in dates  # the day before the 'latest' scoring date
    assert max(dates) < snapshot  # never a file from the snapshot day or later


def test_history_event_summary():
    change = {"cveId": "CVE-2024-1", "created": "2024-03-01T10:00:00.000", "eventName": "Initial Analysis",
              "details": [{"action": "Added", "type": "CVSS V3.1", "newValue": "NIST AV:N/..."},
                          {"action": "Added", "type": "CPE Configuration", "newValue": "..."},
                          {"action": "Changed", "type": "Reference Type", "newValue": "..."}]}
    summary = summarise_history_event(change)
    assert summary["added_cvss3"] and summary["added_cpe"] and not summary["added_cvss2"] and not summary["added_cwe"]
    assert summary["details_logged"]
    assert not summarise_history_event({"cveId": "CVE-2016-1", "created": "2016-01-04T00:00:00", "details": []})["details_logged"]


def test_sha256_of_gzip_content(tmp_path):
    path = tmp_path / "x.json.gz"
    with gzip.open(path, "wb") as handle:
        handle.write(b"hello")
    assert sha256_of_file(path, decompress=True) == "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824"
