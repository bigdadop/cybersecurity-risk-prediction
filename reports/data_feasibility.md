# Data feasibility report

**Project:** Cybersecurity Risk Prediction Using Machine Learning
**Data snapshot analysed:** 2026-10-25 (CISA KEV catalogue version 2026.10.23)

> **Source documents.** The research paper and the interim progress report were not available while
> this prototype was built (2026-10-25). The requirements used here come from the project brief,
> which restates the objectives of those documents. The project team should compare this
> report with the documents and record any differences in `reports/decisions.md`.

## 1. The question

The project wants to estimate, for an **organisation's assets**, the likelihood of a future security
incident, combine it with impact, rank the assets and explain the result. The first step is to check
whether public data can support that target honestly: is there a dataset in which assets, their
vulnerabilities and later incident outcomes are linked and time-stamped?

## 2. Candidate sources

| Source | Official location | Access | Terms (as identified) | Useful fields | Time information | Used? |
|---|---|---|---|---|---|---|
| NVD CVE records (JSON 2.0 yearly feeds) | https://nvd.nist.gov/vuln/data-feeds | HTTPS download, no login; `.meta` file with SHA-256 | Public U.S. government data (NVD terms of use apply) | CVE ID, publication date, CNA, description, CVSS v2/v3.x/v4 scores, CWE, affected products (CPE), references | Publication date; `lastModified`; the snapshot shows **today's** state of each record | Yes |
| NVD CVE Change History API | https://services.nvd.nist.gov/rest/json/cvehistory/2.0 | HTTPS API; 5 requests per 30 s without a key, faster with a free key | Public U.S. government data | Dated change events per CVE; we use **Initial Analysis** events and which data they added | Exact timestamp of each change | Yes |
| CISA Known Exploited Vulnerabilities (KEV) | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | JSON feed, no login | Public U.S. government data | CVE ID, vendor/product, **dateAdded**, ransomware flag | dateAdded (catalogue started 2021-11-03) | Yes (label + history features) |
| FIRST EPSS daily scores | https://www.first.org/epss/ (files on epss.empiricalsecurity.com) | Daily CSV files since 2021-04-14 | Free to use; FIRST asks users to cite EPSS | EPSS probability and percentile per CVE | One file per day (one day, 2024-12-01, is missing on the server) | Yes (features + baseline) |
| Exploit-DB index | https://gitlab.com/exploit-database/exploitdb | CSV index in a public Git repository | Public repository (OffSec); only the index is used, never exploit code | Exploit ID, CVE codes, published/added dates | Per-exploit dates | Yes (exploit availability) |
| CICIDS2017 | Canadian Institute for Cybersecurity (UNB) | Download from the CIC website | Academic use (see CIC terms) | Network flows from a 5-day lab capture (July 2017) labelled benign/attack type | Capture timestamps (2017 only) | **No** - see 4.3 |
| Real asset inventories with incident outcomes | - | Not public | Confidential organisational data | - | - | **Not available** -> synthetic inventory |

## 3. What the snapshot contains (measured)

| Item | Value |
|---|---|
| CVE records (rejected CVEs removed) | 395,302 (18,638 rejected removed) |
| CVEs published per year | 2016: 6,449 · 2020: 18,322 · 2022: 25,073 · 2024: 39,953 · 2025: 48,151 · 2026 (to 25 Oct): 86,424 |
| NVD status | Modified 244,823 · Analyzed 76,976 · Deferred 58,429 · Awaiting Analysis 8,524 · Received 4,854 · Undergoing Analysis 1,696 |
| KEV entries | 1,756; added per year: 2021: 311 · 2022: 555 · 2023: 187 · 2024: 186 · 2025: 245 · 2026: 272 |
| NVD Initial Analysis events (2016 onwards) | 251,009 events covering 249,909 CVEs |
| Any CVSS v3.x score today | 72.4% of CVEs (NVD's own score: 49.8%, the CNA's score: 41.3%) |
| CVEs with an Exploit-DB exploit (any date) | 25,094 (6.3%) |
| Data-quality report | `artifacts/data_quality.json` (re-created by the `validate` stage) |

## 4. Findings

### 4.1 An asset-level incident dataset cannot be built from public data

No public source links an organisation's assets to their vulnerabilities **and** to later incidents.
KEV inclusion shows that a vulnerability has been exploited somewhere; it does not show that every
asset with that vulnerability was compromised. EPSS is a published estimate of exploitation activity,
not a measurement for a particular asset. An asset-level model trained on real outcomes is therefore not
feasible with public data. Building one from invented outcomes would only measure how well a model can
learn the rules used to invent them.

### 4.2 A CVE-level prediction task with real, dated labels is feasible

KEV's `dateAdded` gives a dated, public event for each CVE. Combined with features that existed before a
given date, this supports an honest **forward-looking** task: *will CISA add this CVE to KEV within the next
90 days?* The resulting probabilities can then be used, under stated assumptions, to score assets in a
**synthetic** inventory. Asset-level results are a demonstration, not evidence.

### 4.3 CICIDS2017 is not combined with the vulnerability data

CICIDS2017 rows are network flows recorded in a laboratory in July 2017, labelled with attack types. They
have no CVE identifiers and no link to the assets or time periods of the vulnerability data. Joining them
would pretend that flows and vulnerabilities are observations of the same task. Its labelling has also
been shown to contain significant errors (Engelen, Rimmer & Joosen, 2021). It is left out of the primary
strategy and noted as possible future work (a separate network-anomaly signal for a real organisation).

### 4.4 Today's NVD snapshot leaks future information unless it is time-gated

NVD records change after publication, and the changes are not independent of the label. Measured on this
snapshot (`artifacts/leakage_audit.json`):

* **Re-analysis after KEV listing.** Among CVEs published before 2016, **72.2%** of the KEV-listed ones
  (198 CVEs) have an NVD CVSS v3 score that NVD's first analysis did not add, so it was added later, often
  when CISA listed the CVE. Only **1.1%** of the other 73,310 old CVEs have one. Used naively, "has a
  CVSS v3 score" would almost give away the label for old CVEs.
* **Analysis timing.** 437 of 1,564 KEV CVEs with an analysis record were first analysed by NVD only
  **after** CISA listed them. The share grew as NVD's 2024 backlog built up: 2.3% for 2021 listings,
  11.9% (2022), 43.4% (2023), 50.3% (2024), 58.2% (2025) and 29.2% (2026).
* **Fields copied from KEV.** NVD records of KEV CVEs contain `cisaExploitAdd`, `cisaActionDue` and
  similar fields. They are pure label information and are never used.

**Consequence:** every NVD-derived feature is used only from the date NVD's first analysis added it, which
the Change History API provides. CVEs published before 2016 count from publication, except for CVSS v3,
which did not exist when they were first analysed. Checks on old CVEs showed no comparable gap for
product (CPE), CWE or CVSS v2 data: coverage is about 99-100% for both KEV and non-KEV CVEs. CWE
specificity is slightly higher for KEV CVEs (68.7% vs 57.7%), which is a small residual risk.

### 4.5 Class balance and the number of positives

Positive rates are about 1 in 10,000 eligible CVEs per quarter (test: 211 positives among 2,081,474
CVE-quarters). Accuracy is meaningless at this balance, so PR-AUC, precision@k and recall@k are used.
Test metrics rest on about 30 positives per quarter, so uncertainty must be reported.

## 5. Chosen design (details in `reports/methodology.md`)

| Element | Decision |
|---|---|
| Observation unit | One CVE on one quarterly cutoff date *T* (1 Jan / 1 Apr / 1 Jul / 1 Oct) |
| Eligible | Published before *T*, not rejected, not already in KEV before *T* |
| Prediction horizon | 90 days |
| Label rule | 1 if CISA added the CVE to KEV on a day in [*T*, *T* + 90 days), else 0 |
| Features | Only information timestamped before *T* (NVD fields gated by the Initial Analysis date) |
| Splits | Train 2022-01-01...2023-10-01 (8 cutoffs) · validation 2024 (4) · test 2025-01-01...2026-07-01 (7) |
| Complete labels | The last test window ends 2026-09-28, before the KEV snapshot (2026-10-23) - checked in code |
| Assets | Synthetic inventory of 240 assets mapped to real CVEs through NVD product data |
| Impact | CVSS v3.x impact sub-score; regression estimate from text when no v3.x score exists |

## 6. Limitations of the resulting labels

* **Proxy:** a KEV listing is public evidence of exploitation somewhere. It is not an incident at a
  given organisation.
* **Incomplete negatives:** KEV only lists vulnerabilities with a CVE ID, reliable evidence of active
  exploitation and clear remediation guidance (CISA BOD 22-01). Many exploited vulnerabilities are never
  listed, so a 0 means "not listed within 90 days", not "never exploited".
* **US focus and policy effects:** CISA's priorities and process changes affect when entries are added.
  An example is the back-filling of old CVEs in 2022, when 435 of the 566 training positives were listed.
  In June 2026 CISA replaced BOD 22-01 with BOD 26-04 (according to secondary sources), which may change
  future listing behaviour.
* **Removed entries:** CVEs that CISA removed from KEV no longer appear in the current catalogue.
* **Residual timing gaps:** CVSS values or descriptions edited after the cutoff (without a new analysis
  event) cannot be fully reconstructed from the data used.

## 7. Conclusion

A real-data, time-respecting CVE-level dataset can be built and evaluated honestly. A real asset-level
incident dataset cannot be built from public sources. The prototype therefore validates the likelihood
model on real data and demonstrates the asset-level workflow (risk score, ranking, explanations) on a
clearly labelled synthetic inventory. A semi-synthetic check with real KEV outcomes and simulated assets
is reported, but it is not presented as real-world evidence.
