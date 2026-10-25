"""Data dictionary: source, meaning, type, availability, preprocessing and limitations
of every model feature (plus the identifiers and the label).

It is generated from the same feature lists the code uses, so it cannot drift away
from the implementation. Output: artifacts/data_dictionary.csv
Run:  python -m src.data.data_dictionary
"""

import pandas as pd

from src.config import load_config
from src.data.feature_engineering import COUNT_FEATURES, describe_feature, feature_lists
from src.services.artifacts import artifact_dir
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)

NVD_RULE = "Only if NVD's first analysis (before the cutoff) added it; old CVEs: from publication"
SOURCE_INFO = {
    "age_days": ("NVD (publication date)", "Known at publication", ""),
    "cvss3_base": ("NVD or CNA", "NVD v3 only if added by the first analysis before the cutoff; else CNA score",
                   "Scoring practice differs between NVD and CNAs; missing for ~25% of eligible CVEs"),
    "cvss3_exploitability": ("NVD or CNA", "Same rule as cvss3_base", "Same as cvss3_base"),
    "cvss3_impact": ("NVD or CNA", "Same rule as cvss3_base", "Same as cvss3_base"),
    "cvss2_base": ("NVD", NVD_RULE, "NVD stopped producing v2 scores in 2022"),
    "n_products": ("NVD CPE configurations", NVD_RULE, "Product lists can grow in later re-analyses"),
    "epss_score": ("FIRST EPSS daily file", "File published the day before the cutoff",
                   "EPSS model versions changed (v2 2022, v3 2023, v4 2025); designed for 30-day exploitation activity"),
    "epss_percentile": ("FIRST EPSS daily file", "Same as epss_score", "Relative to all CVEs scored that day"),
    "epss_change_30d": ("FIRST EPSS daily files", "Day before the cutoff minus 31 days before",
                        "Missing for CVEs not yet scored a month earlier"),
    "exploitdb_count": ("Exploit-DB index (CSV)", "Exploits whose later of published/added date is before the cutoff",
                        "Exploit-DB covers only part of public exploit code; activity has declined in recent years"),
    "days_since_first_exploit": ("Exploit-DB index (CSV)", "Same as exploitdb_count", "Missing when there is no exploit"),
    "exploitdb_has_exploit": ("Exploit-DB index (CSV)", "Same as exploitdb_count", "Same as exploitdb_count"),
    "kev_vendor_prior_count": ("CISA KEV + NVD CPE", "KEV entries with date_added before the cutoff",
                               "Vendor naming in CPE is not always consistent"),
    "kev_product_prior_count": ("CISA KEV + NVD CPE", "KEV entries with date_added before the cutoff",
                                "CPE product names can be version-specific"),
    "kev_cna_prior_count": ("CISA KEV + NVD CVE record", "KEV entries with date_added before the cutoff",
                            "Large CNAs (e.g. MITRE) mix many vendors"),
    "nvd_analysed": ("NVD change history", "Initial Analysis event dated before the cutoff", ""),
    "affects_os": ("NVD CPE configurations", NVD_RULE, ""),
    "affects_application": ("NVD CPE configurations", NVD_RULE, ""),
    "affects_hardware": ("NVD CPE configurations", NVD_RULE, ""),
    "cvss3_source": ("Derived", "Same rule as cvss3_base", ""),
    "cwe": ("NVD or CNA", "NVD CWE per NVD rule, else the CNA's CWE (known at publication)",
            "Generic CWEs (NVD-CWE-noinfo/Other) are treated as unknown; NVD sometimes refines CWEs later"),
    "cna": ("NVD CVE record (sourceIdentifier) + NVD source list", "Known at publication", ""),
    "vendor": ("NVD CPE configurations", NVD_RULE,
               "Redistributors (Linux distributions, NetApp) are used only when no other vendor is listed"),
}
CVSS_COMPONENT_INFO = ("NVD or CNA (CVSS v3 vector)", "Same rule as cvss3_base", "'not_scored' when no v3 vector is usable")


def preprocessing_for(group):
    return {
        "numeric": "Median imputation + missing indicator, standardised",
        "count": "log(1 + x), median imputation + missing indicator, standardised",
        "binary": "Used as 0/1",
        "categorical": "Most frequent training categories one-hot encoded; rare/unseen -> 'infrequent'",
    }[group]


def build_data_dictionary(config):
    rows = [
        {"feature": "cve_id", "role": "identifier", "type": "string", "source": "NVD",
         "meaning": "CVE identifier", "availability": "-", "preprocessing": "Not a model input", "limitations": ""},
        {"feature": "cutoff", "role": "identifier", "type": "date", "source": "Study design",
         "meaning": "Date on which the prediction is made (quarterly)", "availability": "-",
         "preprocessing": "Not a model input", "limitations": ""},
        {"feature": "label", "role": "target", "type": "0/1", "source": "CISA KEV (dateAdded)",
         "meaning": "1 if CISA added the CVE to KEV within 90 days after the cutoff",
         "availability": "Future information - never a feature", "preprocessing": "-",
         "limitations": "KEV is incomplete and US-focused: a 0 does not prove the CVE was never exploited; "
                        "a 1 does not mean a given organisation was attacked"},
    ]
    groups = feature_lists(config)
    for group in ("numeric", "count", "binary", "categorical"):
        for feature in groups[group]:
            if feature.startswith("kw_"):
                source, availability, limitations = ("NVD description text", "Known at publication",
                                                     "Simple phrase matching; descriptions can be edited later")
            elif feature in SOURCE_INFO:
                source, availability, limitations = SOURCE_INFO[feature]
            else:
                source, availability, limitations = CVSS_COMPONENT_INFO
            rows.append({"feature": feature, "role": "model input",
                         "type": {"numeric": "number", "count": "count", "binary": "0/1", "categorical": "category"}[group],
                         "source": source, "meaning": describe_feature(feature), "availability": availability,
                         "preprocessing": preprocessing_for(group), "limitations": limitations})
    frame = pd.DataFrame(rows)
    assert set(COUNT_FEATURES) <= set(frame["feature"])
    return frame


def run_data_dictionary(config):
    frame = build_data_dictionary(config)
    path = artifact_dir(config) / "data_dictionary.csv"
    frame.to_csv(path, index=False)
    log.info("Data dictionary with %d entries written to %s", len(frame), path)
    return frame


def main():
    setup_logging()
    run_data_dictionary(load_config())


if __name__ == "__main__":
    main()
