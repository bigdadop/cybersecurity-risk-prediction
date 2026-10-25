# Architecture

## 1. Data flow

```mermaid
flowchart LR
    subgraph Sources["Public sources (real)"]
        NVD[NVD CVE feeds]
        HIST[NVD change history]
        KEV[CISA KEV]
        EPSS[FIRST EPSS daily]
        EDB[Exploit-DB index]
    end
    INV[(Synthetic asset inventory)]

    Sources --> D[download<br/>data/raw + manifest]
    D --> I[ingest<br/>data/interim/*.parquet]
    I --> V[validate<br/>quality report + leakage audit]
    V --> F[dataset<br/>features as of each cutoff + labels]
    F --> T[train<br/>LR / RF / XGBoost, select, calibrate]
    I --> R[regress<br/>impact estimation]
    T --> E[evaluate<br/>test split, once]
    T --> X[explain<br/>SHAP]
    I --> INV
    INV --> P[predict<br/>CVE probabilities -> asset risk, ranking]
    T --> P
    R --> P
    X --> P
    E --> REP[figures + report]
    P --> UI[Streamlit dashboard]
    E --> UI
    X --> UI
```

Each stage reads the previous stage's **saved** outputs and writes its own, so a stage can be re-run on
its own (`python -m src.services.pipeline --only <stage>`). The dashboard never trains or downloads
anything; it only reads `artifacts/` and `data/processed/dataset_summary.json`.

## 2. Module responsibilities

| Module | Responsibility |
|---|---|
| `src/config.py` | Load `config/project_config.yaml`, build paths and the quarterly cutoff dates |
| `src/data/download.py` | Download NVD feeds (verified against NVD's SHA-256), NVD change history ("Initial Analysis"), the NVD source list, KEV, EPSS daily files and the Exploit-DB index; caching and `manifest.json` |
| `src/data/ingest.py` | Stream-parse the raw files into tidy tables (`cves`, `cve_products`, `nvd_analysis`, `kev`, `exploitdb`, `cna_names`); load EPSS on demand |
| `src/data/validate.py` | Schema / range / duplicate checks with clear errors; data-quality report; leakage audit |
| `src/data/labels.py` | Eligibility rule, KEV label rule, label-window completeness and split-order checks |
| `src/data/feature_engineering.py` | "As of the cutoff" features with time-gated NVD data; feature lists and descriptions |
| `src/data/dataset.py` | Build the train (sampled), validation and test (complete) datasets and the scoring-date tables |
| `src/data/preprocess.py` | The shared scikit-learn preprocessor (imputation, log for counts, scaling, one-hot) |
| `src/data/synthetic_inventory.py` | Generate the synthetic organisation; open-vulnerability logic for any date |
| `src/data/data_dictionary.py` | Generate the data dictionary from the code's feature lists |
| `src/models/baselines.py` | CVSS and EPSS ranking baselines |
| `src/models/train_classifier.py` | Train the three model types on small grids, select on validation, calibrate, train ablations and sensitivity variants |
| `src/models/train_regressor.py` | Impact sub-score regression (baselines, Ridge, XGBoost) |
| `src/models/evaluate.py` | Metric functions (tie-aware precision@k, safe AUCs, calibration, bootstrap) and the one-time test evaluation |
| `src/models/leakage_experiment.py` | Naive-snapshot comparison |
| `src/models/predict.py` | Inference on the scoring dates: CVE probabilities, impact, asset scores, explanations |
| `src/risk/scoring.py` | Likelihood, impact and risk formulas |
| `src/risk/ranking.py` | Ranking, driver text and rule-based suggested actions |
| `src/risk/categories.py` | Application-defined risk categories |
| `src/explainability/shap_explainer.py` | SHAP values, global importance, stability and local explanations |
| `src/services/pipeline.py` | Command-line orchestration of all stages; `run_manifest.json` |
| `src/services/launcher.py` | The one-command start shared by every system: system checks, packages, which data and stages are needed, checks of the saved results, the dashboard on port 8080 (section 8) |
| `src/services/artifacts.py` | Artifact paths and JSON/model save-load helpers |
| `src/services/figures.py`, `report.py` | Figures and the experiment report, drawn only from saved results |
| `app/` | Streamlit dashboard: `streamlit_app.py` (navigation), `pages/` (5 pages), `components/` (data loading, charts, UI pieces) |
| `run.ps1`, `run.sh`, `run.command` | Platform start-up files: find Python 3.12/3.13, create `.venv`, then start the shared launcher |
| `scripts/smoke_test.py` | Starts a launcher like a user would and checks start-up, HTTP health and Ctrl+C (used by CI) |

The code deliberately uses plain functions and pandas tables. Only one small class exists
(`LogitCalibratedModel`), because the calibrated model must be saved and loaded as one object. Every
methodological constant lives in the YAML configuration.

## 3. Model artifacts

| Artifact | Content |
|---|---|
| `artifacts/models/{logistic_regression,random_forest,xgboost}.joblib` | Best pipeline (preprocessor + model) of each type, plus a `.json` with parameters and validation metrics |
| `artifacts/models/selected_calibrated.joblib` | The selected pipeline wrapped with its Platt (log-odds) calibration - used for all predictions |
| `artifacts/models/ablation_*.joblib`, `refit_train_validation.joblib`, `sensitivity_without_kev_buildout.joblib` | Experiment variants |
| `artifacts/models/impact_regressor.joblib` | TF-IDF + CNA regression pipeline |
| `artifacts/models/training_summary.json` | Grid results, selection, calibration parameters |

The files are written by `save_model` in `src/services/artifacts.py`, which stores XGBoost boosters in
XGBoost's portable model format. XGBoost's own pickle format would also store compiler-specific
training state that the Windows build cannot read (decision D29).

Inference always goes through the saved pipeline, so the preprocessing at prediction time is exactly
the preprocessing fitted on the training data. `validate_model_frame` checks the input schema before
every training or prediction call.

## 4. Scoring process (per scoring date)

1. Load the scoring-date table: every published CVE, with "as of" features; CVEs already in KEV are
   flagged.
2. p<sub>i</sub> = calibrated model probability for eligible CVEs, 1.0 for CVEs already in KEV.
3. Technical impact t<sub>i</sub> = CVSS v3.x impact sub-score / 6, or the regression estimate / 6.
4. Open (asset, CVE) pairs from the synthetic inventory for that date.
5. `score_assets` → likelihood, impact, risk score; `rank_assets` → rank and category;
   `attach_explanations` → drivers and suggested actions.
6. SHAP explanations for every CVE open on an asset and the 200 highest-probability CVEs.
7. Save `artifacts/risk/<date>_assets.parquet`, `_asset_vulnerabilities.parquet`, `_cves.parquet`,
   `_cve_explanations.parquet` and `scoring_summary.json`.

## 5. Explainability process

`ModelExplainer` takes the fitted preprocessor and the selected model out of the saved pipeline and
transforms rows with the training-fitted preprocessor. It computes SHAP values with `TreeExplainer`
(or `LinearExplainer` for logistic regression), sums one-hot columns back to their original feature,
and turns the top contributions into plain-language sentences using the feature descriptions from
`feature_engineering.py`.

## 6. Dashboard integration

```
app/streamlit_app.py      page config, navigation, sidebar (scoring date, data snapshot, reload button)
app/components/data.py    cached readers for artifacts/ (None when a file is missing)
app/components/charts.py  Plotly figures (validated palette, dark/light aware, legends, one axis)
app/components/ui.py      styling, notes, provenance pills, category labels, empty states
app/pages/*.py            Overview · Asset Risk Explorer · Explainability · Model Performance · Data & Methodology
```

The pages show where their numbers come from (pills: real public data / synthetic assets / model
predictions). When an artifact is missing, they show an empty state that names the pipeline command,
never placeholder numbers. `tests/test_dashboard.py` runs every page through the real entry point,
both with no results and with real results.

## 7. Configuration and reproducibility

* One YAML file controls dates, horizon, sampling, model grids, calibration, regression, inventory
  assumptions and the risk formula.
* `data/raw/manifest.json` fixes the data snapshot. The validate stage copies it to
  `artifacts/data_snapshot.json`, which is committed with the results, so the dashboard and readers of
  the repository can see the exact snapshot (URLs, download times, SHA-256) without the raw data.
* `artifacts/run_manifest.json` records the stage timings, package versions and configuration hash.
  The hash is taken with line endings normalised (`src/config.py::config_fingerprint`), so a Windows
  checkout does not look like a changed configuration.
* `environment.yml` and `requirements.txt` pin identical versions.

## 8. Start-up on Windows, macOS and Linux

```
run.ps1 (Windows) ─┐
run.sh (macOS/Linux)├─> find Python 3.12/3.13, create .venv ─> .venv python -m src.services.launcher
run.command (macOS) ┘        (only this part differs per system)       │
                                                                       ├─ 1 system checks (lock, port 8080)
                                                                       ├─ 2-3 Python and packages
                                                                       ├─ 4-5 plan: data and pipeline stages
                                                                       ├─ 6 checks (models, results, pages)
                                                                       └─ 7 Streamlit on 127.0.0.1:8080
```

* **One implementation.** The platform files contain no project logic. Everything after creating
  `.venv` is in one Python module, so Windows, macOS and Linux run the same code.
  * The module imports only the standard library at the top, because it runs before the packages are
    installed.
  * The work that needs the packages runs in fresh child processes (`plan`, `check`).
* **Reuse instead of retraining.** The plan compares four things with `artifacts/run_manifest.json`:
  * the expected outputs of every stage;
  * the stage completion times;
  * the configuration fingerprint;
  * the data snapshot.

  Only the out-of-date stages run.
* **Results mode.** A fresh clone has no `data/raw/`. Instead of downloading 300 MB and running for 40
  minutes, the launcher uses the committed results. It checks them in step 6, using a small built-in
  sample instead of real CVE rows.
* **Platform details**
  * Paths are handled with `pathlib`.
  * Every file is read and written as UTF-8, and child processes get `PYTHONUTF8=1`.
  * The lock file checks for a running process with the Win32 API on Windows (`os.kill` there would
    end the process).
  * The program using port 8080 is identified with `netstat`/`tasklist` on Windows and `lsof`/`ss`
    elsewhere.
  * Ctrl+C (and Ctrl+Break, or SIGTERM on macOS/Linux) stops Streamlit before the launcher exits.
  * `.gitattributes` keeps LF line endings for the shell scripts and CRLF for the PowerShell scripts.
* **Verification.** `.github/workflows/ci.yml` runs the real launchers on Windows, macOS and Ubuntu
  from a fresh checkout, then the dependency checks and the test suite.
