"""Schema validation gives clear errors for bad input."""

import numpy as np
import pandas as pd
import pytest

from src.data.ingest import parse_cve, vulnerable_products
from src.data.validate import (DataValidationError, raise_if_problems, validate_cves, validate_epss_frame,
                               validate_interim_tables, validate_kev, validate_model_frame)
from tests.conftest import make_world, random_model_frame


def test_valid_world_passes():
    validate_interim_tables(make_world(), snapshot_date="2026-10-25")


def test_malformed_and_duplicate_ids_are_reported():
    cves = make_world()["cves"]
    cves.loc[0, "cve_id"] = "CVE-24-1"
    cves.loc[1, "cve_id"] = cves.loc[2, "cve_id"]
    problems = validate_cves(cves)
    assert any("malformed" in p for p in problems)
    assert any("duplicate" in p for p in problems)


def test_missing_column_and_out_of_range_scores():
    cves = make_world()["cves"]
    assert any("missing required column 'published'" in p for p in validate_cves(cves.drop(columns=["published"])))
    cves.loc[0, "nvd_cvss3_base"] = 11
    assert any("outside [0, 10]" in p for p in validate_cves(cves))


def test_kev_dates_are_checked():
    kev = make_world()["kev"]
    assert validate_kev(kev, "2026-10-25") == []
    kev.loc[0, "date_added"] = pd.Timestamp("2027-01-01")
    assert any("after the data snapshot" in p for p in validate_kev(kev, "2026-10-25"))


def test_epss_range_check():
    epss = pd.DataFrame({"cve_id": ["CVE-2024-0001"], "epss_score": [1.5], "epss_percentile": [0.5]})
    assert any("epss_score" in p for p in validate_epss_frame(epss))


def test_error_message_names_the_table():
    with pytest.raises(DataValidationError, match="Table 'cves' failed validation"):
        raise_if_problems("cves", ["missing required column 'published'"])


def test_model_frame_validation(config):
    frame = random_model_frame(config)
    validate_model_frame(frame, config)
    with pytest.raises(DataValidationError, match="missing required column 'epss_score'"):
        validate_model_frame(frame.drop(columns=["epss_score"]), config)
    bad = frame.copy()
    bad.loc[0, "age_days"] = -5
    with pytest.raises(DataValidationError, match="negative"):
        validate_model_frame(bad, config)
    bad = frame.copy()
    bad.loc[0, "cvss3_base"] = np.inf
    with pytest.raises(DataValidationError, match="infinite"):
        validate_model_frame(bad, config)
    duplicated = pd.concat([frame, frame.iloc[:1]])
    with pytest.raises(DataValidationError, match="duplicate"):
        validate_model_frame(duplicated, config)


def test_parse_cve_record_and_kev_fields_are_not_copied():
    record = {
        "id": "CVE-2024-3400", "sourceIdentifier": "psirt@paloaltonetworks.com", "published": "2024-04-12T08:15:06.230",
        "lastModified": "2024-04-20T00:00:00.000", "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "en", "value": "A command injection vulnerability."}],
        "metrics": {"cvssMetricV31": [
            {"source": "nvd@nist.gov", "type": "Primary", "exploitabilityScore": 3.9, "impactScore": 5.9,
             "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8}},
            {"source": "psirt@paloaltonetworks.com", "type": "Secondary", "exploitabilityScore": 3.9, "impactScore": 6.0,
             "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "baseScore": 10.0}}]},
        "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-77"}]}],
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:*:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:h:paloaltonetworks:pa-220:-:*:*:*:*:*:*:*"}]}]}],
        "cisaExploitAdd": "2024-04-12", "references": [],
    }
    row = parse_cve(record)
    assert row["nvd_cvss3_base"] == 9.8 and row["cna_cvss3_base"] == 10.0
    assert row["cwe_nvd"] == "CWE-77" and row["has_cisa_kev_fields"] is True
    assert "cisaExploitAdd" not in row
    assert vulnerable_products(record["configurations"]) == {("o", "paloaltonetworks", "pan-os")}
