"""Build the model features for every eligible CVE on a cutoff date T ("as of T").

THE RULE: a value may be used only if it was publicly known BEFORE the cutoff day T.

How each feature group follows the rule:
  CVE basics      age at T, the CNA (organisation that published the CVE) and keyword
                  flags from the description. All known at publication.
  CVSS v3 (NVD)   NVD's own score. Used only if NVD's "Initial Analysis" happened before T
                  AND that analysis added the v3 score. (If NVD added v3 later, during a
                  re-analysis, we do not know when - and NVD often re-analyses a CVE right
                  after CISA lists it in KEV - so that score is never used.)
  CVSS v3 (CNA)   The score the CNA supplied with the CVE record, known at publication.
  CVSS v2 (NVD)   Same rule as NVD v3. CVEs published before the history window
                  (2016) are assumed to have been scored when they were published.
  CWE / products  Weakness type and affected vendors/products from NVD's analysis
                  (same timing rule). A CWE supplied by the CNA is known at publication.
  EPSS            The EPSS score published the day before T, and its change over 30 days.
  Exploit-DB      Public exploits whose date (the later of published/added) is before T.
  Threat history  Number of KEV entries that the same vendor / product / CNA had before T.

The fields NVD copies from KEV (cisaExploitAdd, ...) are never used.
"""

import numpy as np
import pandas as pd

from src.data.ingest import load_epss
from src.data.labels import kev_ids_before

# CVSS v3 vector codes -> (feature name, {code: readable value})
CVSS_COMPONENTS = {
    "AV": ("attack_vector", {"N": "network", "A": "adjacent", "L": "local", "P": "physical"}),
    "AC": ("attack_complexity", {"L": "low", "H": "high"}),
    "PR": ("privileges_required", {"N": "none", "L": "low", "H": "high"}),
    "UI": ("user_interaction", {"N": "none", "R": "required"}),
    "S": ("scope", {"U": "unchanged", "C": "changed"}),
    "C": ("confidentiality_impact", {"N": "none", "L": "low", "H": "high"}),
    "I": ("integrity_impact", {"N": "none", "L": "low", "H": "high"}),
    "A": ("availability_impact", {"N": "none", "L": "low", "H": "high"}),
}
NOT_SCORED = "not_scored"

NUMERIC_FEATURES = [
    "age_days", "cvss3_base", "cvss3_exploitability", "cvss3_impact", "cvss2_base", "n_products",
    "epss_score", "epss_percentile", "epss_change_30d",
    "exploitdb_count", "days_since_first_exploit",
    "kev_vendor_prior_count", "kev_product_prior_count", "kev_cna_prior_count",
]
# Counts with a long tail (a few CVEs list thousands of products): the preprocessor
# applies log(1 + x) to these before scaling. Tree models are unaffected by this.
COUNT_FEATURES = ["age_days", "n_products", "exploitdb_count", "days_since_first_exploit",
                  "kev_vendor_prior_count", "kev_product_prior_count", "kev_cna_prior_count"]

# Linux distributions and other redistributors list many repackaged products, so they
# are only treated as the "main vendor" when no other vendor is listed for the CVE.
REDISTRIBUTOR_VENDORS = {"debian", "fedoraproject", "canonical", "opensuse", "suse", "novell",
                         "redhat", "centos", "netapp"}
BASE_BINARY_FEATURES = ["nvd_analysed", "exploitdb_has_exploit", "affects_os", "affects_application", "affects_hardware"]
CATEGORICAL_FEATURES = ["cvss3_source"] + [name for name, _ in CVSS_COMPONENTS.values()] + ["cwe", "cna", "vendor"]

# Plain-English descriptions, used by the data dictionary, the dashboard and SHAP plots.
FEATURE_DESCRIPTIONS = {
    "age_days": "Days between the CVE's publication and the cutoff date",
    "cvss3_base": "CVSS v3.x base score known at the cutoff (NVD if analysed, else the CNA's score)",
    "cvss3_exploitability": "CVSS v3.x exploitability sub-score known at the cutoff",
    "cvss3_impact": "CVSS v3.x impact sub-score known at the cutoff",
    "cvss2_base": "CVSS v2 base score from NVD known at the cutoff (mostly older CVEs)",
    "n_products": "Number of distinct vulnerable products in NVD's CPE data known at the cutoff",
    "epss_score": "EPSS probability published the day before the cutoff",
    "epss_percentile": "EPSS percentile published the day before the cutoff",
    "epss_change_30d": "Change in EPSS score over the 30 days before the cutoff",
    "exploitdb_count": "Number of public exploits in Exploit-DB dated before the cutoff",
    "days_since_first_exploit": "Days since the first Exploit-DB exploit (missing if none)",
    "kev_vendor_prior_count": "KEV entries with the same main vendor added before the cutoff",
    "kev_product_prior_count": "Most KEV entries (added before the cutoff) for any one of the CVE's products",
    "kev_cna_prior_count": "KEV entries published by the same CNA added before the cutoff",
    "nvd_analysed": "1 if NVD had analysed the CVE before the cutoff",
    "exploitdb_has_exploit": "1 if at least one public exploit was in Exploit-DB before the cutoff",
    "affects_os": "1 if NVD lists an operating system as vulnerable",
    "affects_application": "1 if NVD lists an application as vulnerable",
    "affects_hardware": "1 if NVD lists a hardware device as vulnerable",
    "cvss3_source": "Where the CVSS v3.x score came from: nvd, cna or not_scored",
    "attack_vector": "CVSS v3 attack vector (network / adjacent / local / physical)",
    "attack_complexity": "CVSS v3 attack complexity (low / high)",
    "privileges_required": "CVSS v3 privileges required (none / low / high)",
    "user_interaction": "CVSS v3 user interaction (none / required)",
    "scope": "CVSS v3 scope (unchanged / changed)",
    "confidentiality_impact": "CVSS v3 confidentiality impact (none / low / high)",
    "integrity_impact": "CVSS v3 integrity impact (none / low / high)",
    "availability_impact": "CVSS v3 availability impact (none / low / high)",
    "cwe": "Weakness type (CWE) known at the cutoff",
    "cna": "Organisation (CNA) that published the CVE",
    "vendor": "Main vulnerable vendor in NVD's CPE data known at the cutoff ('unknown' if not analysed)",
}


def keyword_features(config):
    return [f"kw_{name}" for name in config["features"]["description_keywords"]]


def feature_lists(config):
    """The groups of model input columns ('count' features are also numeric)."""
    return {
        "numeric": [c for c in NUMERIC_FEATURES if c not in COUNT_FEATURES],
        "count": list(COUNT_FEATURES),
        "binary": BASE_BINARY_FEATURES + keyword_features(config),
        "categorical": list(CATEGORICAL_FEATURES),
    }


def all_feature_names(config):
    groups = feature_lists(config)
    return groups["numeric"] + groups["count"] + groups["binary"] + groups["categorical"]


def describe_feature(name):
    if name.startswith("kw_"):
        return f"1 if the description mentions {name[3:].replace('_', ' ')}"
    return FEATURE_DESCRIPTIONS.get(name, name)


# ---------------------------------------------------------------------------
# Part 1: things that do not depend on the cutoff (computed once)
# ---------------------------------------------------------------------------
def parse_cvss_vectors(vectors, prefix):
    """Split CVSS v3 vector strings into one readable column per component."""
    parsed = pd.DataFrame(index=vectors.index)
    for code, (name, values) in CVSS_COMPONENTS.items():
        codes = vectors.str.extract(rf"/{code}:([A-Z])", expand=False)
        parsed[f"{prefix}_{name}"] = codes.map(values)
    return parsed


def primary_vendor_table(products):
    """Main vendor of each CVE = the non-redistributor vendor with the most vulnerable
    products (ties: A-Z); a redistributor only if it is the only vendor listed."""
    counts = products.groupby(["cve_id", "vendor"]).size().rename("n").reset_index()
    counts["redistributor"] = counts["vendor"].isin(REDISTRIBUTOR_VENDORS)
    counts = counts.sort_values(["cve_id", "redistributor", "n", "vendor"], ascending=[True, True, False, True])
    return counts.drop_duplicates("cve_id").set_index("cve_id")["vendor"]


def main_products(products):
    """(cve_id, vendor_product) pairs without redistributor products, unless a CVE lists
    only redistributor products. Used for the product-level KEV history count."""
    redistributor = products["vendor"].isin(REDISTRIBUTOR_VENDORS)
    only_redistributors = redistributor.groupby(products["cve_id"]).transform("all")
    keep = products[~redistributor | only_redistributors]
    return pd.DataFrame({"cve_id": keep["cve_id"], "vendor_product": keep["vendor"] + ":" + keep["product"]}).drop_duplicates()


def nvd_availability_dates(cves, history_start):
    """For each kind of NVD data, the date from which it may be used as a feature.

    NaT means "never usable": either NVD has no such data, or NVD added it at an
    unknown later date (a re-analysis), which could be after the CVE entered KEV."""
    has_event = cves["initial_analysis_date"].notna()
    unlogged = has_event & ~cves["details_logged"].fillna(False).astype(bool)
    # CVEs published before the history window were analysed before it started; we
    # assume (as was normal before NVD's 2024 backlog) that this happened at publication.
    pre_window = ~has_event & (cves["published"] < history_start)

    def usable_from(added_flag, value_present, allow_pre_window):
        added = cves[added_flag].fillna(False).astype(bool)
        from_event = cves["initial_analysis_date"].where(has_event & (added | unlogged))
        if allow_pre_window:
            from_event = from_event.fillna(cves["published"].where(pre_window))
        return from_event.where(value_present)

    dates = pd.DataFrame(index=cves.index)
    # CVSS v3 did not exist when pre-2016 CVEs were first analysed, so a v3 score on
    # such a CVE was added later at an unknown date -> not usable.
    dates["nvd_cvss3_from"] = usable_from("added_cvss3", cves["nvd_cvss3_base"].notna(), allow_pre_window=False)
    dates["nvd_cvss2_from"] = usable_from("added_cvss2", cves["nvd_cvss2_base"].notna(), allow_pre_window=True)
    dates["nvd_cpe_from"] = usable_from("added_cpe", cves["n_products"] > 0, allow_pre_window=True)
    dates["nvd_cwe_from"] = usable_from("added_cwe", cves["cwe_nvd"].notna(), allow_pre_window=True)
    has_nvd_data = (cves["nvd_cvss2_base"].notna() | cves["nvd_cvss3_base"].notna()
                    | (cves["n_products"] > 0) | cves["cwe_nvd"].notna())
    dates["nvd_analysed_from"] = cves["initial_analysis_date"].fillna(cves["published"].where(pre_window & has_nvd_data))
    return dates


def prepare_static_features(tables, config):
    """Per-CVE columns that do not change with the cutoff, plus the 'usable from' dates.

    Also adds tables["cve_main_products"] (products without redistributors), which the
    threat-history features need on every cutoff."""
    tables["cve_main_products"] = main_products(tables["cve_products"])
    cves = tables["cves"].merge(tables["nvd_analysis"], on="cve_id", how="left")
    history_start = pd.Timestamp(config["download"]["nvd_history_start"])
    static = cves[["cve_id", "published", "source_identifier",
                   "nvd_cvss3_base", "nvd_cvss3_exploitability", "nvd_cvss3_impact",
                   "cna_cvss3_base", "cna_cvss3_exploitability", "cna_cvss3_impact",
                   "nvd_cvss2_base", "cwe_nvd", "cwe_cna", "n_products"]].copy()
    static = pd.concat([static, nvd_availability_dates(cves, history_start),
                        parse_cvss_vectors(cves["nvd_cvss3_vector"].fillna(""), "nvd"),
                        parse_cvss_vectors(cves["cna_cvss3_vector"].fillna(""), "cna")], axis=1)

    # CNA name (falls back to the raw identifier, e.g. an e-mail address).
    names = tables["cna_names"].set_index("source_identifier")["cna_name"]
    static["cna_name"] = static["source_identifier"].map(names).fillna(static["source_identifier"])

    # Main vendor and the kinds of products (CPE part: o = OS, a = application, h = hardware).
    products = tables["cve_products"]
    static["primary_vendor"] = static["cve_id"].map(primary_vendor_table(products)).fillna("unknown")
    parts = products.groupby("cve_id")["part"].agg(set)
    for part, column in (("o", "affects_os"), ("a", "affects_application"), ("h", "affects_hardware")):
        static[column] = static["cve_id"].map(parts.apply(lambda s, p=part: int(p in s))).fillna(0).astype(int)

    # Keyword flags from the description text.
    text = cves["description"].fillna("").str.lower()
    for name, phrases in config["features"]["description_keywords"].items():
        static[f"kw_{name}"] = np.zeros(len(text), dtype=int)
        for phrase in phrases:
            static[f"kw_{name}"] |= text.str.contains(phrase, regex=False).astype(int)
    return static.set_index("cve_id", drop=False)


def clean_cwe(value):
    """NVD uses 'NVD-CWE-noinfo' / 'NVD-CWE-Other' when no specific CWE fits."""
    if not isinstance(value, str) or not value:
        return None
    if value in ("NVD-CWE-noinfo", "NVD-CWE-Other"):
        return None
    return value


# ---------------------------------------------------------------------------
# Part 2: features on one cutoff date
# ---------------------------------------------------------------------------
def threat_history_counts(eligible, cutoff, static, tables):
    """KEV entries added before the cutoff for the same main vendor, the same products
    and the same CNA. Only the CVE's OWN vendor/products known at the cutoff are used;
    the KEV entries counted all have date_added < cutoff."""
    kev_before = tables["kev"].loc[tables["kev"]["date_added"] < cutoff, "cve_id"]
    vendor_counts = static.loc[static["cve_id"].isin(kev_before), "primary_vendor"].value_counts()
    products = tables["cve_main_products"]
    product_counts = products[products["cve_id"].isin(kev_before)].groupby("vendor_product")["cve_id"].nunique()
    cna_counts = static.loc[static["cve_id"].isin(kev_before), "source_identifier"].value_counts()

    # Vendor and products of the eligible CVEs, only where NVD's product data was usable.
    use_cpe = eligible["nvd_cpe_from"] < cutoff
    own = products[products["cve_id"].isin(eligible.loc[use_cpe, "cve_id"])]
    product_max = own["vendor_product"].map(product_counts).fillna(0).groupby(own["cve_id"]).max()

    result = pd.DataFrame(index=eligible.index)
    vendor = eligible["primary_vendor"].where(use_cpe)
    result["kev_vendor_prior_count"] = vendor.map(vendor_counts).fillna(0)
    result["kev_product_prior_count"] = eligible["cve_id"].map(product_max).fillna(0)
    result["kev_cna_prior_count"] = eligible["source_identifier"].map(cna_counts).fillna(0)
    return result


def exploit_features(eligible, cutoff, exploitdb):
    before = exploitdb[exploitdb["exploit_date"] < cutoff]
    counts = before.groupby("cve_id").size()
    first = before.groupby("cve_id")["exploit_date"].min()
    result = pd.DataFrame(index=eligible.index)
    result["exploitdb_count"] = eligible["cve_id"].map(counts).fillna(0)
    result["exploitdb_has_exploit"] = (result["exploitdb_count"] > 0).astype(int)
    result["days_since_first_exploit"] = (cutoff - eligible["cve_id"].map(first)).dt.days
    return result


def epss_features(eligible, epss_now, epss_month_ago):
    now = epss_now.set_index("cve_id")
    before = epss_month_ago.set_index("cve_id")["epss_score"]
    result = pd.DataFrame(index=eligible.index)
    result["epss_score"] = eligible["cve_id"].map(now["epss_score"])
    result["epss_percentile"] = eligible["cve_id"].map(now["epss_percentile"])
    result["epss_change_30d"] = result["epss_score"] - eligible["cve_id"].map(before)
    return result


def build_features_at(cutoff, static, tables, epss_now, epss_month_ago, config, include_known_exploited=False):
    """Feature table (one row per eligible CVE) for a single cutoff date.

    With include_known_exploited=True (used only for asset scoring) the CVEs that are
    already in KEV before the cutoff are kept too, marked known_exploited = 1. They are
    never used to train or evaluate the model."""
    cutoff = pd.Timestamp(cutoff)
    published_before = static["published"] < cutoff
    already_in_kev = static["cve_id"].isin(kev_ids_before(tables["kev"], cutoff))
    keep = published_before if include_known_exploited else published_before & ~already_in_kev
    eligible = static[keep]

    features = pd.DataFrame({"cve_id": eligible["cve_id"], "cutoff": cutoff}, index=eligible.index)
    if include_known_exploited:
        features["known_exploited"] = already_in_kev[keep].astype(int)
    features["published"] = eligible["published"]
    features["age_days"] = (cutoff - eligible["published"]).dt.days

    # CVSS v3: NVD's score if usable at the cutoff, otherwise the CNA's score.
    use_nvd = eligible["nvd_cvss3_from"] < cutoff
    use_cna = ~use_nvd & eligible["cna_cvss3_base"].notna()
    features["cvss3_source"] = np.select([use_nvd, use_cna], ["nvd", "cna"], NOT_SCORED)
    for part in ("base", "exploitability", "impact"):
        features[f"cvss3_{part}"] = eligible[f"nvd_cvss3_{part}"].where(use_nvd, eligible[f"cna_cvss3_{part}"].where(use_cna))
    for name, _ in CVSS_COMPONENTS.values():
        chosen = eligible[f"nvd_{name}"].where(use_nvd, eligible[f"cna_{name}"].where(use_cna))
        features[name] = chosen.fillna(NOT_SCORED)
    features["cvss2_base"] = eligible["nvd_cvss2_base"].where(eligible["nvd_cvss2_from"] < cutoff)

    # NVD analysis status, products and weakness type.
    use_cpe = eligible["nvd_cpe_from"] < cutoff
    features["nvd_analysed"] = (eligible["nvd_analysed_from"] < cutoff).astype(int)
    features["n_products"] = eligible["n_products"].where(use_cpe, 0)
    features["vendor"] = eligible["primary_vendor"].where(use_cpe, "unknown")
    for column in ("affects_os", "affects_application", "affects_hardware"):
        features[column] = eligible[column].where(use_cpe, 0)
    nvd_cwe = eligible["cwe_nvd"].map(clean_cwe).where(eligible["nvd_cwe_from"] < cutoff)
    features["cwe"] = nvd_cwe.fillna(eligible["cwe_cna"].map(clean_cwe)).fillna("unknown")
    features["cna"] = eligible["cna_name"]

    # Time-varying signals.
    features = features.join(epss_features(eligible, epss_now, epss_month_ago))
    features = features.join(exploit_features(eligible, cutoff, tables["exploitdb"]))
    features = features.join(threat_history_counts(eligible, cutoff, static, tables))
    for column in keyword_features(config):
        features[column] = eligible[column]
    return features.reset_index(drop=True)


def load_epss_for_cutoff(raw_dir, manifest, cutoff):
    """EPSS published the day before the cutoff, and 31 days before the cutoff."""
    cutoff = pd.Timestamp(cutoff)
    now = load_epss(raw_dir, manifest, cutoff - pd.Timedelta(days=1))
    month_ago = load_epss(raw_dir, manifest, cutoff - pd.Timedelta(days=31))
    return now, month_ago
