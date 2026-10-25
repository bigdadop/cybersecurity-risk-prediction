# Requirements traceability and completion matrix

Status values:

* **Done** - implemented and tested;
* **Done (not fully validated)** - implemented, but the evidence is limited for the reason given;
* **Partial** - only part of the requirement is implemented;
* **Not done** - not implemented.

Requirements come from the project brief; the original research paper and interim report
were not available (decision D01). Test files are in `tests/`; evidence files are in `artifacts/` and
`reports/`.

## Research objectives

| Req. | Requirement | Implementation | Test / evidence | Status |
|---|---|---|---|---|
| O1.1 | Common, documented feature set from security sources | `src/data/ingest.py`, `feature_engineering.py`; NVD, NVD change history, KEV, EPSS, Exploit-DB | `test_labels.py`, `test_data_validation.py`; `artifacts/data_dictionary.csv` | Done |
| O1.2 | CVE ID and CVSS attributes, vulnerability age | `cvss3_*`, 8 vector components, `cvss2_base`, `age_days` | `test_labels.py::test_nvd_data_is_used_only_after_its_analysis_date` | Done |
| O1.3 | Patch status and patch delay | Simulated per asset (`synthetic_inventory.py`), used to decide which vulnerabilities are open | `test_synthetic_inventory.py` | Done (synthetic, by necessity) |
| O1.4 | Exploit availability / exploitation evidence | Exploit-DB features; KEV used for the label and for history counts | `test_labels.py::test_exploits_and_kev_history_only_count_the_past` | Done |
| O1.5 | EPSS score | `epss_score`, `epss_percentile`, `epss_change_30d` (file from the day before the cutoff) | `test_download.py::test_epss_files_are_from_before_each_cutoff` | Done |
| O1.6 | Exposed services / ports, configuration indicators, asset or segment characteristics | Synthetic inventory: segment, internet exposure, open ports, EDR, MFA, admin interface, criticality; used in the exposure factor, impact and suggestions | `test_ranking.py`, `test_scoring.py` | Done (synthetic) |
| O1.7 | Threat-intelligence flags | KEV history counts per vendor / product / CNA before the cutoff | `test_labels.py` | Done |
| O1.8 | Clearly defined target label | KEV listing within 90 days (`labels.py`) | `test_labels.py::test_label_window` | Done |
| O1.9 | Data dictionary (source, meaning, type, availability, preprocessing, limitations) | `src/data/data_dictionary.py` → `artifacts/data_dictionary.csv`; dashboard page 5 | generated from the code's feature lists | Done |
| O1.10 | CICIDS2017 "where appropriate" | Assessed and excluded (no CVE/asset link, label issues) | `reports/data_feasibility.md` §4.3 | Done (by documented exclusion) |
| O2.1 | Logistic regression baseline, random forest, XGBoost | `train_classifier.py` | `test_model_pipeline.py::test_each_model_type_gives_valid_probabilities` | Done |
| O2.2 | Consistent features, splits and evaluation conditions | One preprocessor, same rows/weights; every method scores the same test CVEs | `evaluate.py`; `reports/experiment_results.md` §3 | Done |
| O2.3 | Probability estimate; is it calibrated and what event does it represent | Platt scaling on log-odds (validation); event = KEV listing within 90 days; test calibration reported (3× too high) | `artifacts/evaluation/calibration.json`, `figures/calibration.png` | Done |
| O3.1 | Regression with an explicitly defined target and justified metrics | CVSS v3.x impact sub-score from text + CNA; RMSE, MAE, R²; baselines | `test_model_pipeline.py::test_regression_pipeline_and_metrics`; `regression_metrics.json` | Done |
| O3.2 | No invented severity label; proxy documented | Observed NVD label; described as technical, not incident, impact | `reports/methodology.md` §8 | Done |
| O4.1 | Risk = likelihood × impact with defined scales and range | `src/risk/scoring.py`; 0-1 components, 0-100 score | `test_scoring.py` (hand-calculated cases) | Done |
| O4.2 | Configurable without rewriting the pipeline | `config/project_config.yaml` → `risk_scoring` | `test_scoring.py::test_configured_weights` | Done |
| O5.1 | Rank assets highest to lowest | `src/risk/ranking.py::rank_assets` | `test_ranking.py::test_rank_order_and_ties` | Done |
| O5.2 | Per asset: ID, vulnerability/exposure info, likelihood, impact, score, category with thresholds, drivers, suggested actions | `attach_explanations`; Asset Risk Explorer page | `test_ranking.py::test_drivers_and_suggestions`; `test_dashboard.py` | Done |
| O5.3 | Categories described as application-defined | `src/risk/categories.py`; dashboard notes | `test_ranking.py::test_category_thresholds` | Done |
| O6.1 | SHAP global importance, per-prediction explanations, principal features, visualisations | `shap_explainer.py`; Explainability page; `figures/shap_summary.png` | additivity check (error ~2e-5) | Done |
| O6.2 | Importance vs attribution vs causation explained | Explainability page, methodology §11, viva notes §8 | - | Done |
| O6.3 | SHAP compatibility handled | TreeExplainer (XGBoost/RF), LinearExplainer fallback for LR | `explainer_info.json` | Done (LR path not exercised: XGBoost was selected) |
| O7.1 | Time-respecting split | Quarterly cutoffs; train 2022-23, validation 2024, test 2025-26 | `test_labels.py::test_split_order`, `test_configured_splits_are_chronological` | Done |
| O7.2 | ROC-AUC, PR-AUC, precision@k, recall@k, RMSE, MAE | `evaluate.py`, `train_regressor.py` | `test_evaluation.py` (ties, edge cases, bootstrap = scikit-learn) | Done |
| O7.3 | Ranking quality vs baselines (CVSS, LR, ensembles; EPSS added) | Comparison table, ranking agreement, positive ranks | `reports/experiment_results.md` §3-4 | Done |
| O7.4 | Explanation stability | Spearman and top-10 overlap across test cutoffs (0.996 / 95%) | `explainability/stability.json` | Done |
| O7.5 | Document imbalance, missing labels, FP/FN risks, drift, uncertainty | `reports/limitations.md`, experiment report | - | Done |

## Data, labels and leakage (brief §5)

| Req. | Requirement | Implementation / evidence | Status |
|---|---|---|---|
| L1 | Data feasibility report (sources, access, terms, fields, time, unit, horizon, label rule, limitations, asset-level feasibility) | `reports/data_feasibility.md` | Done |
| L2 | One coherent primary strategy | CVE-level KEV task + synthetic asset layer (D02) | Done |
| L3 | Synthetic data reproducible and clearly distinguished | Seed 42; `data_origin = synthetic`; pills and notes in the dashboard | Done |
| L4 | Only features available at the cutoff; no circular use of exploitation evidence | Time-gated NVD fields, KEV history before the cutoff only, KEV fields in NVD never used; leakage audit | Done (`test_future_information_cannot_change_the_features`) |
| L5 | Chronological train / validation / test; preprocessing and resampling fitted on training only | `dataset.py`, `preprocess.py` | Done (`test_fit_uses_training_rows_only`) |
| L6 | No duplicate observations within a partition; target-derived fields excluded | `validate_model_frame` (duplicate check); forbidden-columns test | Done |
| L7 | Horizon related to the available labels; incomplete windows rejected | `check_label_windows_complete` | Done (`test_incomplete_label_windows_are_rejected`) |

## Dashboard (brief §8-9)

| Req. | Requirement | Status |
|---|---|---|
| D1 | Overview: assets evaluated, score distribution, categories, vulnerability/exposure summary, top assets, model status and data source | Done |
| D2 | Asset Risk Explorer: searchable, sortable table with the required columns; asset selection and details | Done |
| D3 | Explainability: global importance, SHAP summary, individual explanations, plain language, attribution ≠ causation | Done |
| D4 | Model performance: ROC/PR curves, precision@k, regression metrics, comparison table, evaluation period, caveats, honest not-yet-evaluated state | Done |
| D5 | Data & methodology: sources, coverage, feature definitions, label rule, periods, models, formula, limitations | Done |
| D6 | Filters, search, sorting, selected-asset explanation, CSV export, clearly labelled synthetic data | Done (synthetic data is labelled on every page; there is no separate "mode" toggle because the asset layer is always synthetic) |
| D7 | Works with missing or partial results | Done (`test_dashboard.py`: empty states for all 5 pages) |
| D8 | Restrained dark theme, readable tables, labelled risk colours, table views | Done (validated palette; browser-tested) |

## Experiments (brief §11)

| Req. | Research question / requirement | Evidence | Status |
|---|---|---|---|
| E1 | Do ML rankings differ from CVSS rankings? | Spearman 0.34, top-100 overlap 0, median rank of positives (report §4) | Done |
| E2 | Logistic regression vs ensembles | Report §3 | Done |
| E3 | Classification performance on later observations | Report §3 (7 test cutoffs, per-cutoff table) | Done |
| E4 | Defensible regression target and its performance | Report §6 | Done |
| E5 | Feature contributions | Report §7, SHAP | Done |
| E6 | Sensitivity to labels, time period and data limitations | Training period (re-fit; without build-out), data sources (3 ablations), leakage experiment. **Not run: alternative horizons** (e.g. 30/180 days) | Partial |
| E7 | Positive-class prevalence reported; undefined metrics handled | Report §1/§3; `safe_*` metric functions | Done |
| E8 | Confusion matrices / threshold measures | Alert budget and validation-F1 threshold (report §3) | Done |
| E9 | Tuning on train/validation only | Grid results (report §2) | Done |
| E10 | No significance claims without analysis | Bootstrap intervals described as conditional, not a significance test | Done |
| E11 | Machine-readable results + readable summaries | `artifacts/evaluation/*.csv/json`, generated report | Done |

## Engineering, tests and documentation (brief §6, 10, 13, 14)

| Req. | Requirement | Status |
|---|---|---|
| T1 | Python stack (pandas, NumPy, scikit-learn, XGBoost, SHAP, Plotly/Matplotlib, Streamlit, pytest, joblib) with pinned versions | Done (Python 3.12, D22) |
| T2 | Modular architecture separating data, models, risk, explainability, services, app | Done (`docs/architecture.md`) |
| T3 | Reproducible workflow stages 1-13 with seeds, logging, caching, manifest | Done (`src/services/pipeline.py`) |
| T4 | Tests: schema, errors, preprocessing consistency, labels, leakage, split order, scoring, ranking, categories, valid outputs, metric edge cases, regression targets, dashboard empty states, artifact loading | Done (93 tests) |
| T5 | README, methodology, experiment report, architecture, user guide, limitations, viva preparation | Done |
| T6 | References verified against authoritative sources | Done for the list in `reports/references.md`; **the documents' own reference lists could not be checked** (not available) | Partial |
| T7 | Final research paper describing the implementation that exists | **Not done** - the paper and report were not available; this repository provides the verified material (methodology, results, limitations) for updating them | Not done |
| T8 | Windows / macOS / Linux run options | One-command start: `run.ps1` (Windows), `run.sh` and `run.command` (macOS, Linux), all handing over to `src/services/launcher.py`.<br>**Linux, local (2026-10-26):** `run.sh`, `run.command` and the shared launcher reach RUNNING on port 8080, answer the health check and stop on Ctrl+C (exit code 130); 93 tests pass.<br>**Linux, local (2026-10-25):** the Conda environment, `scripts/run_linux.sh` and the Docker image passed the 68 tests of that time.<br>**GitHub Actions** (`.github/workflows/ci.yml`; run 40239026021 on commit `de5e399`, 2026-10-26; fresh checkout, committed results):<br>• Windows Server 2025: `run.ps1` (Windows PowerShell 5.1) created `.venv` with `py -3.12`, installed the packages and reached RUNNING; the shared launcher stopped on Ctrl+Break (exit code 130); 93 tests passed.<br>• macOS 26 (Apple silicon): `run.sh` and `run.command` (bash 3.2) reached RUNNING and stopped on Ctrl+C (exit code 130); 93 tests passed.<br>• Ubuntu 24.04: the same with Python 3.12 and 3.13.<br>No Windows or macOS machine was used directly | Done (Windows and macOS verified in CI only) |

## Summary

**Done:** 7 of 7 research objectives (O1-O7), the data/leakage requirements, all dashboard
requirements and the engineering requirements.

**Partial:**

* horizon sensitivity (E6);
* checking the documents' own references (T6).

**Not done:** rewriting the research paper and interim report (T7), because those documents were not
available.

**Inherent limits:** asset-level results use synthetic data and cannot validate real-world asset risk
(see `reports/limitations.md`).
