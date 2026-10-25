# Cybersecurity Risk Prediction Using Machine Learning

[![CI](https://github.com/bigdadop/cybersecurity-risk-prediction/actions/workflows/ci.yml/badge.svg)](https://github.com/bigdadop/cybersecurity-risk-prediction/actions/workflows/ci.yml)

A research prototype that combines public vulnerability data to estimate which vulnerabilities are
likely to be exploited, turns that into an explainable risk score per asset, and ranks the assets for
review. It has a reproducible pipeline, time-respecting evaluation against CVSS and EPSS, SHAP
explanations and a Streamlit dashboard.

**Authors:** Aditya Kumar Singh and Kshitij Bajpai - School of Computer Science and Engineering,
Galgotias University.

> **Status of the source documents.** The project's research paper and interim progress report were
> not available when this prototype was built (2026-10-25). The requirements were taken from the
> project brief; see `reports/decisions.md` (D01) and `reports/traceability.md`.

![Dashboard overview](docs/images/dashboard_overview.png)

## Quick start

Open a terminal **in the project folder** and run the command for your system:

| System | Command |
|---|---|
| **Windows** (PowerShell) | `powershell -NoProfile -ExecutionPolicy Bypass -File .\run.ps1` - or simply `.\run.ps1` if your PowerShell already allows scripts |
| **macOS** (Terminal) | `bash run.sh` - or double-click `run.command` in Finder |
| **Linux** | `bash run.sh` |

Then open **http://localhost:8080** in your browser. Stop the dashboard with **Ctrl+C** in the
terminal window.

* **First start:** creates the virtual environment `.venv` and installs the pinned packages. This takes
  a few minutes, downloads several hundred MB from PyPI and needs about 1.1 GB of disk space.
* **Later starts:** take 10-30 seconds. Nothing is retrained.
* **Status line:** the launcher prints `Application status : RUNNING` only after the dashboard has
  passed its health check.

### Prerequisites

| | Windows 10/11 | macOS (Apple silicon) | Linux |
|---|---|---|---|
| Python | 3.12 (recommended) or 3.13: [python.org](https://www.python.org/downloads/windows/) (tick *Add python.exe to PATH*) or `winget install Python.Python.3.12` | 3.12 or 3.13: [python.org](https://www.python.org/downloads/macos/) or `brew install python@3.12` | 3.12 or 3.13 with the `venv` module (Ubuntu/Debian: `sudo apt install python3.12-venv`), or the Conda environment |
| Extra | - | **`brew install libomp`**: XGBoost needs the OpenMP runtime. Homebrew is available from https://brew.sh | - |
| Port | 8080 must be free | 8080 must be free | 8080 must be free |

Python 3.11 and older cannot be used: the pinned packages, for example numpy 2.5, publish no wheels
for them. Python 3.14 and newer are not supported yet. The launcher finds a suitable Python by
itself:

* **Windows:** through the `py` launcher, the project's Conda environment or `python` on the `PATH`.
* **macOS/Linux:** `python3.12`/`python3.13` on the `PATH`, the usual Homebrew and python.org
  locations, or the Conda environment.

To choose an interpreter yourself, set `PYTHON`, as shown in the options table below.

### Windows: "running scripts is disabled on this system"

Windows does not run PowerShell scripts by default. The command in the quick-start table avoids this
for that one PowerShell process only; it changes no system setting:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\run.ps1
```

* **Same window only:** run `Set-ExecutionPolicy -Scope Process Bypass` and then `.\run.ps1`.
* **Downloaded ZIP:** if the project was unpacked from a ZIP file, `Unblock-File .\run.ps1` removes
  the "downloaded from the internet" mark.

### macOS: double-clicking run.command

`run.command` opens Terminal and runs `run.sh`. macOS may refuse to open a downloaded file the first
time ("cannot be opened because it is from an unidentified developer"). To allow it:

* right-click the file, choose **Open**, then **Open** again; or
* run `xattr -d com.apple.quarantine run.command` once.

If Terminal reports "permission denied", run `chmod +x run.command run.sh`.

### What the launcher does

`run.ps1` (Windows) and `run.sh` / `run.command` (macOS, Linux) are thin start-up files. They only find
Python and create `.venv`. They then hand over to **one shared launcher**, `src/services/launcher.py`,
so every system runs the same steps:

1. **System checks**
   * The project files are present.
   * No second copy of the launcher is running.
   * Port 8080 is free. The launcher never switches to another port and never stops other programs.
     If something uses the port, it names that program (as far as the system allows) and stops.
2. **Python:** the Python version in `.venv` is supported.
3. **Packages**
   * `requirements.txt` is installed only when it is missing or has changed.
   * Then `pip check` runs, and the launcher confirms that XGBoost, scikit-learn, SHAP, Streamlit and
     PyArrow load.
4. **Data**
   * Missing public data files are downloaded.
   * On a fresh copy without any local data, the launcher instead uses the results committed to the
     repository (see below) and says so.
5. **Pipeline:** only the stages whose outputs are missing or out of date are re-run.
6. **Checks**
   * The saved models are loaded and score sample rows.
   * The saved results are validated.
   * Every dashboard page is rendered once with Streamlit's test runner.
7. **Dashboard:** Streamlit starts on `127.0.0.1:8080`. The RUNNING banner appears after the health
   check passes, and Ctrl+C stops everything.

### Options

| macOS / Linux | Windows PowerShell | Effect |
|---|---|---|
| `FORCE_RETRAIN=1 bash run.sh` | `$env:FORCE_RETRAIN = "1"; .\run.ps1` | Re-train the models and redo every later stage |
| `FORCE_PIPELINE=1 bash run.sh` | `$env:FORCE_PIPELINE = "1"; .\run.ps1` | Rebuild everything from the public data. This downloads it if needed (internet access, about 40 minutes and 4.5 GB of memory) |
| `HOST=0.0.0.0 bash run.sh` | `$env:HOST = "0.0.0.0"; .\run.ps1` | Also accept connections from other computers. The default, `127.0.0.1`, is this computer only |
| `PYTHON=/path/to/python3.12 bash run.sh` | `$env:PYTHON = "C:\path\to\python.exe"; .\run.ps1` | Interpreter used to create `.venv` |
| `NVD_API_KEY=... bash run.sh` | `$env:NVD_API_KEY = "..."; .\run.ps1` | Faster NVD downloads. The key can also be put in `.env` (copy `.env.example`; `.env` is never committed) |

In PowerShell, `$env:` settings last until the window is closed. To remove one, run
`Remove-Item Env:FORCE_RETRAIN`.

## Saved results and data in this repository

**Committed**

* The code, configuration, documentation and reports.
* The saved results of the documented run, in `artifacts/` (23 MB):
  * the trained models;
  * the evaluation, the SHAP explanations and the asset rankings;
  * the figures;
  * `artifacts/data_snapshot.json`.
* The synthetic asset inventory, in `data/synthetic/`.
* `data/processed/dataset_summary.json`.

**Not committed**

* The public data, in `data/raw/` (about 300 MB).
* The intermediate tables, in `data/interim/` and `data/processed/` (about 170 MB).

These files are not committed for three reasons:

* they are third-party data with their own terms;
* they are too large for a normal Git repository;
* the sources change every day.

`artifacts/data_snapshot.json` identifies the exact snapshot. It records:

* the snapshot date, 2026-10-25;
* every source URL and download time;
* the SHA-256 checksum of every file used.

**Consequence for a fresh copy**

* **Results mode:** the launcher finds no local data and shows the committed results.
* **Rebuilding:** `FORCE_PIPELINE=1` downloads the public data and rebuilds every result. The numbers
  will differ slightly, because the sources are updated daily and the download is a new snapshot.
* **No Git LFS:** none is needed; the largest file is 4.6 MB.

## Problem

Security teams know about vulnerabilities (NVD), exploitation (CISA KEV), exploit predictions (EPSS),
public exploit code (Exploit-DB) and their own assets, but they usually look at these separately.
Severity ratings (CVSS) say how bad a vulnerability could be, not whether it will be exploited. The
project investigates whether a machine-learning workflow can **combine these sources to estimate risk,
prioritise assets, and explain each prediction**.

## Research objectives and where they are implemented

| # | Objective | Implementation |
|---|---|---|
| 1 | Security data integration | `src/data/` - NVD, NVD change history, KEV, EPSS, Exploit-DB merged into time-gated features; data dictionary |
| 2 | Incident-likelihood prediction | `src/models/train_classifier.py` - logistic regression, random forest, XGBoost; calibrated probability of a KEV listing within 90 days |
| 3 | Severity / impact estimation | `src/models/train_regressor.py` - CVSS v3.x impact sub-score from description text (RMSE/MAE) |
| 4 | Combined risk scoring | `src/risk/scoring.py` - risk = 100 × likelihood × impact, configurable |
| 5 | Asset ranking | `src/risk/ranking.py`, `src/models/predict.py` - ranked assets with drivers, categories and suggested actions |
| 6 | Explainability | `src/explainability/shap_explainer.py` - global and per-prediction SHAP |
| 7 | Rigorous evaluation | `src/models/evaluate.py` - chronological test period, PR-AUC, ROC-AUC, precision/recall@k, calibration, bootstrap intervals, baselines |

The full requirement-by-requirement status is in `reports/traceability.md`.

## What is real and what is synthetic

| Real public data | Synthetic (demonstration only) |
|---|---|
| CVEs, their dates, descriptions, CVSS scores, weaknesses and affected products (NVD) | Which assets exist and what software they run |
| When NVD analysed each CVE (NVD change history) | Which CVEs apply to the installed versions |
| When CISA listed a CVE as exploited (KEV) | How quickly each asset is patched |
| EPSS scores and Exploit-DB exploit dates | Network exposure, criticality, security controls |

No public dataset links real organisational assets to incidents, so the likelihood model is trained and
tested on real data, and the asset ranking is demonstrated on a simulated organisation of 240 assets
(`reports/data_feasibility.md`).

## Method in brief

* **Prediction task:** for each CVE that is published and not yet in KEV on a quarterly cutoff date,
  predict whether CISA adds it to KEV within the next **90 days**.
* **Inputs:** only information dated before the cutoff. NVD data is time-gated with NVD's change history,
  because NVD often analyses or re-scores a CVE right after it is listed. That leak was measured:
  72% of old KEV CVEs vs 1% of others have a CVSS v3 score added later.
* **Splits:**
  * train: 8 cutoffs in 2022-2023 (566 positives);
  * validation: 2024 (85 positives), used for model selection and calibration;
  * test: 7 cutoffs from 2025-01-01 to 2026-07-01 (211 positives among 2.08 million CVE-quarters),
    evaluated once.
* **Asset risk score:** 100 × L × I.
  * L = exposure × P(at least one open CVE is known-exploited within 90 days);
  * I = criticality × technical impact;
  * categories: Critical ≥ 50, High ≥ 25, Medium ≥ 10. These are application-defined assumptions.

Details: `reports/methodology.md`. Every choice and its evidence: `reports/decisions.md`.

## Results (test period 2025-01-01 to 2026-07-01, data snapshot 2026-10-25)

| Method | PR-AUC [95% interval] | ROC-AUC | Precision@100 | Recall@500 |
|---|---|---|---|---|
| CVSS ranking (baseline) | 0.0002 [0.0002-0.0003] | 0.672 | 0.000 | 0.004 |
| EPSS ranking (baseline) | 0.0008 [0.0006-0.0012] | 0.663 | 0.010 | 0.062 |
| Logistic regression | 0.0012 [0.0008-0.0023] | 0.826 | 0.004 | 0.066 |
| Random forest | 0.0041 [0.0027-0.0070] | 0.892 | 0.019 | 0.166 |
| **XGBoost (selected, calibrated)** | **0.0044 [0.0028-0.0078]** | **0.890** | **0.019** | **0.152** |

*Random ranking: PR-AUC ≈ 0.0001 (the positive rate).*

* **Relative ranking:** the integrated model ranks future KEV additions far better than CVSS or EPSS on
  this task.
  * The median rank of the real KEV additions is about 9,100 for the model, against 50,000 for EPSS and
    56,000 for CVSS, out of about 300,000 eligible CVEs per quarter.
  * The paired bootstrap interval of the PR-AUC difference to EPSS is +0.0019 to +0.0069.
* **Absolute precision stays low:** of the 100 highest-ranked CVEs per quarter, about 2 were listed
  within 90 days.
* **EPSS at the very top:** EPSS is more precise in the top 10 (4.3% vs 1.4%) and beat the model at 2
  of the 7 test quarters.
* **Calibration:** the probabilities were calibrated on 2024 but are about 3× too high for 2025-2026
  (drift).
* **Impact regression:** test RMSE 1.03 and MAE 0.75 on the 0-6 impact sub-score, against 1.43 / 1.30
  for always predicting the mean.
* **Top SHAP features:** EPSS score, CVE age, and the earlier KEV history of the same CNA, product and
  vendor.

Full, auto-generated results: `reports/experiment_results.md`.

## Dashboard

| Page | Content |
|---|---|
| Overview | Assets scored, risk distribution, categories, top assets, vulnerabilities and exposure, model status |
| Asset Risk Explorer | Search, filter, sort, CSV export; per-asset score breakdown, open CVEs, SHAP reason, suggested actions |
| Explainability | Global SHAP importance and summary; per-CVE explanations in plain language; stability |
| Model Performance | Comparison with intervals, PR/ROC, precision@k, per-quarter results, calibration, regression, experiments |
| Data & Methodology | Sources, coverage, data dictionary, label and splits, leakage evidence, risk formula, limitations |

| Asset Risk Explorer | Model Performance | Explainability |
|---|---|---|
| ![Asset explorer](docs/images/dashboard_asset_explorer.png) | ![Model performance](docs/images/dashboard_model_performance.png) | ![Explainability](docs/images/dashboard_explainability.png) |

A sidebar switch selects the scoring date:

* the current snapshot, where outcomes are not known yet;
* a backtest date, 2026-07-01, which shows which open CVEs CISA actually listed afterwards.

## Running individual steps

The launcher is the easiest way to run the project. The individual steps are available as well, using
the Python of `.venv`:

* macOS/Linux: `.venv/bin/python`;
* Windows: `.venv\Scripts\python.exe`;
* or activate the environment first (`source .venv/bin/activate`, or `.venv\Scripts\Activate.ps1` in
  PowerShell).

```bash
python -m src.services.pipeline                  # download data, train, evaluate, explain, score (first run 25-40 min)
python -m src.services.pipeline --skip-download  # later runs reuse data/raw (~12-15 min)
python -m streamlit run app/streamlit_app.py --server.address 127.0.0.1 --server.port 8080
python -m pytest -q                              # the automated tests
```

**Other ways to set up the project:**

* **Conda:** `conda env create -f environment.yml`, then the helper scripts
  `scripts/run_linux.sh {setup|pipeline|dashboard|test}` (macOS/Linux) or
  `.\scripts\run_windows.ps1 {setup|pipeline|dashboard|test}` (Windows).
* **Docker:** `docker compose run --rm pipeline`, then `docker compose up dashboard`. Docker serves the
  dashboard on http://localhost:8510.

Details for every option: `docs/user_guide.md`.

## Tests and continuous integration

* **Unit tests:** `python -m pytest -q` runs 93 tests:
  * labels and leakage rules, validation, preprocessing;
  * models, metrics, scoring and ranking;
  * every dashboard page, with and without results;
  * the shared launcher's logic;
  * the committed results.

  The tests use small synthetic fixtures. They do not need the public data or internet access.
* **Smoke test:** `python scripts/smoke_test.py` starts the project with the launcher for your system
  and checks four things:
  * the RUNNING banner appears;
  * `http://127.0.0.1:8080/_stcore/health` answers;
  * the dashboard page is served;
  * the launcher stops cleanly when interrupted, freeing port 8080.
* **GitHub Actions** (`.github/workflows/ci.yml`) runs on every push and pull request that changes
  more than documentation. It starts from a fresh checkout on:
  * Windows (Python 3.12);
  * macOS on Apple silicon (Python 3.12);
  * Ubuntu (Python 3.12 and 3.13).

  Each run does the following:
  * runs the smoke test with the real launcher (`run.ps1` on Windows, `run.sh` elsewhere; `run.command`
    as well on macOS);
  * on Windows, also checks line endings and that both PowerShell scripts parse, and interrupts the
    shared launcher with Ctrl+Break;
  * on Ubuntu (Python 3.12), runs ShellCheck on the shell scripts;
  * checks that the installed packages match `requirements.txt` (`pip check` and the pinned versions);
  * runs the full test suite.

### Verification status

What has actually been run, and where. The GitHub Actions column refers to
[run 40239026021](https://github.com/bigdadop/cybersecurity-risk-prediction/actions/runs/40239026021)
on commit `de5e399` (2026-10-26). Later runs are shown by the badge above.

| Check | Linux (local; Ubuntu, Python 3.12) | GitHub Actions (fresh checkout) |
|---|---|---|
| Full pipeline from the downloaded public data | Run (2026-10-25) | Not run (40 minutes, external downloads) |
| Start with the launcher: RUNNING, health check, dashboard page | Passed (`run.sh`, `run.command`, shared launcher) | **Windows Server 2025:** passed (`run.ps1`, Windows PowerShell 5.1)<br>**macOS 26, Apple silicon:** passed (`run.sh` and `run.command`, bash 3.2)<br>**Ubuntu 24.04:** passed (`run.sh`, Python 3.12 and 3.13) |
| Clean stop: exit code 130, port 8080 and lock file released | Passed (Ctrl+C) | **macOS and Ubuntu:** passed (Ctrl+C)<br>**Windows:** passed (Ctrl+Break, shared launcher) |
| Fresh copy without local data ("results mode") | Passed (local fresh clone) | Passed (every job) |
| Installed packages match `requirements.txt` | Passed | Passed (every job) |
| Unit tests | 93 passed | 93 passed (every job) |

**Not verified on any machine:**

* **Intel Macs:** every pinned package publishes wheels for macOS 14 on x86-64 (checked with pip's
  resolver), but nothing was run on one.
* **Windows 10/11 desktop editions:** CI uses Windows Server 2025, which shares its code base with
  Windows 11 24H2.
* **Windows on ARM.**
* **Python 3.13 on Windows and macOS.**
* **A real Ctrl+C keypress in a Windows console:** CI sends Ctrl+Break instead, which the launcher
  handles the same way.
* **Double-clicking `run.command` in Finder:** CI runs the file directly.

## Troubleshooting

| Problem | What to do |
|---|---|
| `running scripts is disabled on this system` (Windows) | Start with `powershell -NoProfile -ExecutionPolicy Bypass -File .\run.ps1` (see above) |
| `Python was not found; run without arguments to install from the Microsoft Store` | Only the Microsoft Store placeholder is installed. Install Python 3.12 from python.org, then open a new PowerShell window |
| `No suitable Python (3.12 or 3.13 with the venv module) was found` | Install Python 3.12, or point the launcher to an interpreter with `PYTHON` (see Options) |
| macOS: `Library not loaded: @rpath/libomp.dylib` | `brew install libomp`, then start again |
| Windows: `DLL load failed` while loading a package | Install the Microsoft Visual C++ Redistributable (x64) from https://aka.ms/vs/17/release/vc_redist.x64.exe, then start again |
| `Port 8080 is already in use` | The message names the program using the port. Stop it, or use its dashboard if it is this project's. The launcher does not stop other programs |
| `The launcher is already running for this project` | Use the other window, or stop it with Ctrl+C. If no launcher is running, delete `.run/launcher.lock` |
| Package installation fails | Check the internet connection or proxy, then start again (downloads are cached). The full log is in `.run/pip-install.log` |
| Windows: pip reports a missing file deep inside `.venv` | The folder path is too long. Move the project to a short path such as `C:\projects\` and start again |
| `.venv` stops working after a Python upgrade | Delete the `.venv` folder and start the launcher again; it is re-created |
| The browser does not open by itself | This is expected (headless server). Open http://localhost:8080 yourself |

More (pipeline errors, memory, Conda): `docs/user_guide.md`, section 6.

## Repository structure

```
run.ps1, run.sh, run.command    start-up files for Windows, macOS/Linux and macOS (double-click)
config/project_config.yaml      every methodological setting (dates, models, risk formula, inventory)
src/data/                       download, ingest, validate, labels, features, dataset, preprocessing, synthetic inventory
src/models/                     baselines, classifier training, regression, evaluation, inference, leakage experiment
src/risk/                       risk scoring, ranking, categories
src/explainability/             SHAP explanations
src/services/                   shared launcher, pipeline orchestration, artifacts, figures, report generation
app/                            Streamlit dashboard (entry point, pages, components)
tests/                          93 pytest tests
data/                           raw / interim / processed (created locally) and synthetic (committed); see data/README.md
artifacts/                      saved results: models, metrics, explanations, rankings, figures (committed)
reports/                        data_feasibility, methodology, experiment_results, limitations, decisions, traceability, references
docs/                           architecture, user_guide, viva_preparation
scripts/                        smoke test, Conda helper scripts for Linux/macOS and Windows
.github/workflows/ci.yml        continuous integration on Windows, macOS and Linux
Dockerfile, docker-compose.yml  optional container setup
environment.yml, requirements.txt  identical pinned versions (Conda / pip)
```

## Technology

Python 3.12 · pandas · NumPy · scikit-learn · XGBoost · SHAP · Streamlit · Plotly · Matplotlib ·
PyArrow · ijson · pytest. Everything runs locally; no database, cloud service or GPU is needed.

## Known limitations

* **Asset level:** the asset rankings use synthetic assets and are not validated predictions.
* **Proxy label:** a KEV listing is public evidence of exploitation somewhere. It is not an incident at
  a given organisation, and KEV is incomplete.
* **Low absolute precision:** the model is a re-ranking aid, not a detector.
* **Drift:** the 2022 KEV build-out, NVD's 2024 backlog and EPSS model changes all fall in the study
  period; probabilities were about 3× too high in the test period.
* **Assumptions in the risk formula:** the exposure factors, criticality weights and category bands are
  assumptions.
* **Development server:** the dashboard is Streamlit's local development server, without
  authentication. Keep the default `127.0.0.1` unless you trust your network.

See `reports/limitations.md` for the full list.

## Responsible use

This is a defensive decision-support prototype. It never scans networks, downloads exploit code or
changes systems. Scores are estimates to help analysts prioritise, not determinations that an asset will
be compromised.

## Licence and data terms

No licence has been chosen for the code yet. Data sources keep their own terms: NVD and CISA KEV are
public U.S. government data; please cite FIRST EPSS when using its scores; only the Exploit-DB CSV index
is used. References: `reports/references.md`.
