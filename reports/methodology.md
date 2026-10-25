# Methodology

This document describes what the prototype actually does. Configuration values are in
`config/project_config.yaml`. The reasons behind the main choices are in `reports/decisions.md`, and
results are in `reports/experiment_results.md`.

## 1. Overview

```
public data (NVD, KEV, EPSS, Exploit-DB) ─► ingestion & validation ─► features "as of" each cutoff
      ─► labels (KEV within 90 days) ─► chronological train / validation / test
      ─► likelihood models (LR, RF, XGBoost) + CVSS / EPSS baselines ─► calibration
      ─► impact regression ─► risk score per asset (synthetic inventory) ─► ranking
      ─► SHAP explanations ─► evaluation ─► dashboard
```

The empirical part (likelihood model, impact regression and their evaluation) uses **real public data
only**. The asset level (inventory, exposure, criticality, patching) is **synthetic** and only
demonstrates how the validated model would be used.

## 2. Observation unit, eligibility and label

* **Observation unit:** one CVE on one cutoff date *T*. Cutoffs are quarterly: 1 January, 1 April,
  1 July and 1 October.
* **Eligible CVEs at *T*:** published before *T*, not rejected, and not already in the CISA KEV
  catalogue before *T*. A CVE already in KEV is known to be exploited, so there is nothing left to
  predict for it.
* **Label:** `1` if CISA added the CVE to KEV on a day *d* with *T* ≤ *d* < *T* + 90 days, otherwise `0`
  (`src/data/labels.py`).
* **Meaning:** "public evidence of exploitation in the wild appeared within the next 90 days". The
  label is a **proxy**. It says nothing about a particular organisation, and a 0 is not proof that the
  CVE was never exploited.
* **Horizon choice:** 90 days matches a quarterly patch-planning cycle. Quarterly cutoffs with 90-day
  windows never overlap, so each KEV addition is a positive at most once (0-2 calendar days per quarter
  fall between windows).
* **Completeness check:** the code refuses to build a split whose label window ends after the KEV
  snapshot (`check_label_windows_complete`), because unknown outcomes would otherwise count as 0.

## 3. Data sources and ingestion

| Source | Stage | What is kept |
|---|---|---|
| NVD JSON 2.0 yearly feeds | `download`, `ingest` | Per CVE: dates, CNA (`sourceIdentifier`), English description, NVD and CNA CVSS v3.x (vector, base, exploitability and impact sub-scores), NVD CVSS v2 base, CVSS v4 base (coverage report only), NVD and CNA CWE, vulnerable CPE products. Streamed with `ijson` (the 2026 feed is 484 MB uncompressed). Rejected CVEs are removed. |
| NVD Change History API | `download`, `ingest` | First **Initial Analysis** event per CVE since 2016, with flags saying whether it added CVSS v3, CVSS v2, CPE and CWE data |
| NVD source list | `download`, `ingest` | CNA identifier → organisation name |
| CISA KEV | `download`, `ingest` | CVE, dateAdded, vendor/product, ransomware flag |
| FIRST EPSS | `download` | Daily files for the day before each cutoff and 31 days before it (40 files) |
| Exploit-DB index | `download`, `ingest` | (CVE, exploit) pairs with the later of the published/added dates |

Every downloaded file is listed with its URL, time and checksum in `data/raw/manifest.json`. NVD feeds
are verified against NVD's published SHA-256. Files already downloaded are reused unless
`--refresh` is given. The `validate` stage checks schemas, ID formats, value ranges and duplicates, and
writes `artifacts/data_quality.json` and `artifacts/leakage_audit.json`.

## 4. Features ("as of" the cutoff)

All features are built by `src/data/feature_engineering.py` under one rule: **a value may be used only if
it was publicly known before the cutoff day**. The full data dictionary is generated into
`artifacts/data_dictionary.csv`.

| Group | Features | Timing rule |
|---|---|---|
| CVE basics | `age_days`, `cna`, 11 description keyword flags (`kw_*`) | Known at publication |
| CVSS | `cvss3_base`, `cvss3_exploitability`, `cvss3_impact`, `cvss3_source`, 8 vector components, `cvss2_base` | NVD v3 only if NVD's first analysis (before *T*) added it; otherwise the CNA's v3 score; v2 from the first analysis (pre-2016 CVEs: from publication) |
| Products / weakness | `vendor` (main vendor), `n_products`, `affects_os/application/hardware`, `cwe`, `nvd_analysed` | From NVD's first analysis before *T*; the CNA's CWE from publication |
| EPSS | `epss_score`, `epss_percentile`, `epss_change_30d` | The file published the day before *T* (and 31 days before) |
| Exploit availability | `exploitdb_count`, `exploitdb_has_exploit`, `days_since_first_exploit` | Exploits dated before *T* (later of published/added date) |
| Threat history | `kev_vendor_prior_count`, `kev_product_prior_count`, `kev_cna_prior_count` | KEV entries added before *T* for the same main vendor / products / CNA |

The main vendor is the vendor with the most vulnerable products. Linux distributions and other
redistributors (Debian, Fedora, Canonical, openSUSE, SUSE, Red Hat, CentOS, NetApp) count as the main
vendor only when they are the only vendor listed. They appear alongside another vendor in 75-99% of
their CVEs. An automated test (`tests/test_labels.py`) changes every input dated on or after the cutoff
and checks that the features stay identical.

## 5. Chronological splits and sampling

| Split | Cutoffs | Rows | Positives | Use |
|---|---|---|---|---|
| Train | 2022-01-01 ... 2023-10-01 (8) | 1,508,454 eligible → 76,277 kept | 566 | Fit preprocessing and models |
| Validation | 2024-01-01 ... 2024-10-01 (4) | 936,602 (all) | 85 | Model selection, calibration, decision threshold |
| Test | 2025-01-01 ... 2026-07-01 (7) | 2,081,474 (all) | 211 | One final evaluation |

* Each split's last label window ends before the next split's first cutoff (checked in code).
* **Negative down-sampling (training only):** all positives plus a random 5% of negatives per cutoff
  (fixed seed). Each kept negative gets sample weight 20, so the weighted data has the real class
  balance. Validation and test keep every CVE, so their metrics are exact.
* The same CVE can appear at several cutoffs (with different "as of" features). This panel design
  matches real use, where every quarter the currently known CVEs are re-ranked. Within a cutoff there
  are no duplicate (CVE, cutoff) rows, which validation checks.

## 6. Preprocessing

One scikit-learn `ColumnTransformer`, fitted on training rows only and stored inside every model
pipeline (`src/data/preprocess.py`):

* numeric features: median imputation + "was missing" indicator + standardisation;
* count features: `log(1 + x)` first, then the same;
* binary features: unchanged;
* categorical features: the 25 most frequent training categories are one-hot encoded, and rarer or
  unseen ones fall into an "infrequent" column.

## 7. Likelihood models and baselines

| Method | Details |
|---|---|
| CVSS ranking (baseline) | CVSS v3.x base score known at *T*, else v2; CVEs without a score are ranked last |
| EPSS ranking (baseline) | EPSS score published the day before *T* |
| Logistic regression | L2-regularised, C ∈ {0.1, 1} |
| Random forest | 300 trees, `max_features="sqrt"`, min_samples_leaf ∈ {5, 20}, max_depth ∈ {12, none} |
| XGBoost | 400 trees, `hist`, subsample 0.8, colsample 0.8, max_depth ∈ {3, 6}, learning_rate ∈ {0.05, 0.1} |

All three ML models use the same features, rows, weights and preprocessing. Every grid point is trained
on the training split and scored on the validation split. **Selection rule (fixed in advance):** the
model type with the highest validation PR-AUC. The selected model's probabilities are calibrated on the
validation split with **Platt scaling on the log-odds**, p = σ(a·logit(p_raw) + b), which is monotonic
and so cannot change any ranking. Experiments re-train the selected configuration:

* without EPSS features;
* without KEV-history features;
* without Exploit-DB features;
* on train + validation;
* without the 2022 KEV build-out cutoffs.

## 8. Severity / impact regression

* **Target:** the CVSS v3.x impact sub-score assigned by NVD (0-6). It measures confidentiality,
  integrity and availability consequences; the base score also mixes in exploitability, which the
  likelihood model already covers.
* **Inputs:** description text (TF-IDF over words and word pairs) and the CNA, both known at
  publication.
* **Split by publication date:** train 2016-2023 (141,986 CVEs), validation 2024 (23,289), test 2025-2026
  (30,775).
* **Models:** training-mean and per-CNA-mean baselines, Ridge regression (α chosen on validation) and
  XGBoost (5,000-term vocabulary, to fit in student-laptop memory). The model with the lower validation
  RMSE is used.
* **Metrics:** RMSE (penalises large errors), MAE (average error in score points) and R².
* **Use:** the estimate is used only for CVEs that have **no** CVSS v3.x score on the scoring date. It
  estimates technical severity, not the business impact of a real incident.

## 9. Risk scoring and ranking (application-defined)

For an asset with open vulnerabilities *i* on the scoring date (`src/risk/scoring.py`):

| Symbol | Definition | Range |
|---|---|---|
| *p<sub>i</sub>* | calibrated probability that CVE *i* is added to KEV within 90 days; **1.0** if it is already in KEV | 0-1 |
| L<sub>vuln</sub> | 1 − ∏(1 − *p<sub>i</sub>*): chance that at least one open CVE is (or becomes) known-exploited, assuming independence | 0-1 |
| *x* | exposure factor (assumption): 1.0 internet-facing, 0.5 internal | 0.5-1 |
| **L** | *x* · L<sub>vuln</sub> | 0-1 |
| *t<sub>i</sub>* | CVSS v3.x impact sub-score / 6, or the regression estimate / 6 | 0-1 |
| T | Σ *p<sub>i</sub>* *t<sub>i</sub>* / Σ *p<sub>i</sub>* (probability-weighted mean; `max` is configurable) | 0-1 |
| *c* | criticality weight for business tier 1-4: 0.25 / 0.5 / 0.75 / 1.0 | 0.25-1 |
| **I** | *c* · T | 0-1 |
| **Risk** | 100 · L · I | 0-100 |

Assets are ranked by risk score, with ties broken by likelihood and then asset ID. Categories are bands
on the score: **Critical ≥ 50, High ≥ 25, Medium ≥ 10, Low < 10**. They are a presentation choice for
this prototype, not an external standard.

* **Primary drivers:** the open CVEs with the largest *p<sub>i</sub>* · *t<sub>i</sub>*.
* **Suggested actions:** transparent rules covering KEV-listed open CVEs, CVEs with *p* ≥ 5%, internet
  exposure, exposed management interfaces, missing EDR, remote access without MFA, and slow patching.
* Nothing is changed automatically.

## 10. Synthetic asset inventory

`src/data/synthetic_inventory.py` (seed 42) creates 240 assets in 13 roles, for example workstations,
web, application and database servers, domain controllers, VPN gateways, hypervisors and network
devices. Each role defines segment, internet exposure, criticality, operating systems, applications and
open ports. Software maps to real NVD CPE vendor/product names (32 products).

For each installed product:

* the product's CVEs published after deployment apply to the installed version with probability 0.35;
* each applicable CVE gets a patch delay drawn from an exponential distribution with mean 14 / 45 / 150
  days (fast / standard / slow patching);
* a small share of CVEs is never patched: 1% / 4% / 12%.

A CVE is open on a date if the asset existed, the CVE was published, NVD's product data linking it to
the product was known, and the simulated patch had not been applied. All of these values are
**assumptions** for demonstration.

## 11. Explainability

`src/explainability/shap_explainer.py` uses `shap.TreeExplainer` on the selected XGBoost model; a
linear explainer is used if logistic regression is selected.

* **Explained output:** the raw score (log-odds) before calibration. Calibration is monotonic, so the
  directions and ordering are unchanged.
* **Additivity check:** base value + Σ SHAP must equal the raw score. The largest error was about 2e-5.
* **Global importance:** mean |SHAP| on all test positives plus 3,000 random test negatives, summed over
  the one-hot columns of each original feature.
* **Local explanations:** the top 5 contributions for every CVE shown on the dashboard, with
  plain-language text.
* **Stability:** the Spearman correlation of the global feature ranking between test cutoffs, and the
  top-10 overlap.
* **Interpretation:** SHAP shows how the *model* uses a feature (attribution), not causation, and it
  does not explain why an attack happened.

## 12. Evaluation

* **Metrics:** PR-AUC (average precision; suits rare positives), ROC-AUC, precision@k and recall@k for
  k ∈ {10, 25, 50, 100, 250, 500} (fixed in advance), Brier score, and a reliability table with 10
  equal-count bins. Undefined metrics (for example no positives) are reported as missing, never as 0
  or 1.
* **Ties:** precision@k counts the expected hits under random ordering of tied scores, which matters for
  CVSS (many CVEs share 9.8).
* **Pooled and per cutoff:** pooled over all test rows, plus per cutoff to show drift. Precision@k is
  the mean over cutoffs.
* **Uncertainty:** a paired bootstrap over positives (200 resamples, negatives fixed, the same resamples
  for every method). With the identity resample it reproduces scikit-learn's PR-AUC and ROC-AUC exactly
  (unit test). It is not a formal significance test and ignores correlation between quarters.
* **Operating points:**
  * an alert budget of 100 CVEs per quarter;
  * the probability threshold maximising F1 on validation.
* **Ranking agreement:** the Spearman correlation and top-100 overlap of the model's ranking with the CVSS
  and EPSS rankings, and the median rank of the real KEV additions.
* **Leakage experiment:** the selected configuration re-trained and tested on naive features from today's
  NVD snapshot.
* **Semi-synthetic asset check:** real KEV outcomes, synthetic assets, pooled over the 7 test quarters.

## 13. Reproducibility

* **Pinned environment:** Python 3.12.15 with identical pins in `environment.yml` and
  `requirements.txt` (checked by a test).
* **Seeds:** fixed random seeds for sampling, models, the inventory and the bootstrap.
* **Fixed data snapshot:** raw files are reused, and the manifest records the snapshot date and
  checksums. Re-downloading later gives newer data and slightly different numbers.
* **Byte-identical rebuild:** rebuilding the datasets from the same raw files gives identical files
  (checked during development).
* **Run record:** `artifacts/run_manifest.json` stores stage timings, package versions and the
  configuration hash. The experiment report is generated from saved results only.
