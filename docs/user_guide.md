# User guide

## 0. Quickest start: one command

Run the command for your system in the project folder, then open **http://localhost:8080**. Stop
with **Ctrl+C**.

| System | Command |
|---|---|
| Windows (PowerShell) | `powershell -NoProfile -ExecutionPolicy Bypass -File .\run.ps1` (or `.\run.ps1` if scripts are allowed) |
| macOS | `bash run.sh`, or double-click `run.command` in Finder |
| Linux | `bash run.sh` |

Prerequisites:

* **Python:** 3.12 (recommended) or 3.13.
* **macOS:** also `brew install libomp` (the OpenMP runtime XGBoost needs).
* **Port:** 8080 must be free.

The README has the installation links and the Windows execution-policy and macOS Gatekeeper notes.

The three start-up files only find Python and create `.venv`. Everything else is done by the shared
launcher `src/services/launcher.py`, identically on every system. It skips what is already done:

1. **System checks:** project files, no second copy running (lock file `.run/launcher.lock`), port 8080
   free.
2. **Python:** `.venv` is created from Python 3.12 or 3.13.
   * Windows looks for `py -3.12` / `py -3.13`, the project's Conda environment, then `python`.
   * macOS/Linux look for `python3.12` / `python3.13`, the Homebrew and python.org locations, then the
     Conda environment.
   * `PYTHON=...` overrides the search.
3. **Packages:** `requirements.txt` is installed into `.venv`, again only when that file changes.
   `pip check` then runs, and the launcher confirms that the native libraries load.
4. **Data**
   * Missing public data files are downloaded (internet needed only then).
   * A fresh copy of the repository has no local data at all. The launcher then uses the saved results
     committed to the repository ("results mode") and says so.
5. **Pipeline**
   * Runs the stages whose outputs are missing or older than the stage before them.
   * Runs all stages when the configuration or the data snapshot changed.
6. **Checks:** loads the saved models and results and renders every dashboard page.
7. **Dashboard:** starts Streamlit on `127.0.0.1:8080`. It prints `Application status : RUNNING` only
   after the health check passes.

| macOS / Linux | Windows PowerShell | Effect |
|---|---|---|
| `FORCE_RETRAIN=1 bash run.sh` | `$env:FORCE_RETRAIN = "1"; .\run.ps1` | Re-train the models and redo every later stage |
| `FORCE_PIPELINE=1 bash run.sh` | `$env:FORCE_PIPELINE = "1"; .\run.ps1` | Rebuild everything from the public data (downloaded if missing) |
| `HOST=0.0.0.0 bash run.sh` | `$env:HOST = "0.0.0.0"; .\run.ps1` | Also accept connections from other computers (default `127.0.0.1`: this computer only) |
| `PYTHON=/path/to/python3.12 bash run.sh` | `$env:PYTHON = "C:\path\to\python.exe"; .\run.ps1` | Interpreter used to create `.venv` |
| `NVD_API_KEY=... bash run.sh` | `$env:NVD_API_KEY = "..."; .\run.ps1` | Faster NVD downloads (can also be set in `.env`) |

**Port 8080 is fixed.** If another program uses it, the launcher shows which one (as far as the system
allows) and stops. It never switches ports or kills anything.

**Runtime files:** the launcher keeps its own files (the lock and the logs `pip-install.log` and
`check.log`) in `.run/`.

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | Normal end |
| 130 | Stopped with Ctrl+C |
| 2 | Missing project files |
| 3 | Another launcher is running |
| 4 | Python problem |
| 5 | Package problem |
| 6 | Port in use |
| 7 | Pipeline failed |
| 8 | Checks failed |
| 9 | Dashboard failed |
| 10 | Download failed |

## 1. Install

The launchers in section 0 do this automatically (a project-local `.venv`). To set up an environment
yourself, choose **one** of the three options. All of them use Python 3.12 and the same package versions.

### Option A - Conda (recommended; Windows, Linux, macOS)

```bash
conda env create -f environment.yml          # first time only (a few minutes)
conda activate cyber-risk-prediction
```
Or use the helper scripts, which create the environment automatically:
`scripts/run_linux.sh setup` (Linux/macOS) or `.\scripts\run_windows.ps1 setup` (Windows PowerShell).

### Option B - pip and a virtual environment

```bash
python3.12 -m venv .venv            # Windows: py -3.12 -m venv .venv
source .venv/bin/activate           # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Option C - Docker Compose (no Python needed on the host)

```bash
docker compose build
docker compose run --rm pipeline     # download data, train, evaluate (writes ./data and ./artifacts)
docker compose up dashboard          # http://localhost:8510
```

## 2. Run the pipeline

```bash
python -m src.services.pipeline                  # everything (first run 25-40 min, mostly downloads)
python -m src.services.pipeline --skip-download  # reuse data/raw (about 12-15 min)
python -m src.services.pipeline --from train     # re-run from a later stage
python -m src.services.pipeline --only evaluate  # one stage
```

| Stage | Typical time* | Peak memory* |
|---|---|---|
| download (first time) | 15-25 min (NVD allows 5 requests / 30 s without a key) | low |
| ingest | ~2.5 min | ~2 GB |
| dataset | ~1.5 min | ~1.7 GB |
| train | ~2.5 min | ~1 GB |
| regress | ~2.5 min | ~2.8 GB |
| evaluate | ~2.5 min | ~3.4 GB |
| leakage, explain, predict, figures, report | ~3 min in total | ~3 GB |

\*Measured on a 12-core Linux machine with 14 GB RAM. A complete run from cached data took 14 min 19 s
with a peak of 4.5 GB when all stages run in one process; an 8 GB laptop works but is slower.

**Faster downloads:** get a free NVD API key (https://nvd.nist.gov/developers/request-an-api-key), copy
`.env.example` to `.env` and set `NVD_API_KEY` (or export the variable in your shell).

**New data:** `python -m src.data.download --refresh` starts a new snapshot; then run the pipeline with
`--skip-download`. Results will change slightly because the public sources are updated daily.

## 3. Use the dashboard

```bash
python -m streamlit run app/streamlit_app.py --server.address 127.0.0.1 --server.port 8080
# then open http://localhost:8080 (the launchers in section 0 do this for you)
```

**Sidebar:** choose the **scoring date**:
* the current date (data snapshot; the outcome is still unknown);
* the backtest date 2026-07-01 (the outcome is known, so you can see which open CVEs CISA listed
  afterwards).

**Reload results** re-reads `artifacts/` after a pipeline run.

| Page | What you can do |
|---|---|
| **Overview** | Headline numbers, risk-score distribution, risk categories, the 10 highest-priority assets, open vulnerabilities by product, exposure summary, model status |
| **Asset Risk Explorer** | Filter by category, role, segment and exposure; search an asset ID or CVE; sort any column; **download the ranked list as CSV**; click a row to see the asset's attributes, the step-by-step score calculation, suggested actions, its open CVEs (linked to NVD) and why the model rates its main CVE highly |
| **Explainability** | Global feature importance and SHAP summary; pick a CVE to see its probability, rank, and the features that raised or lowered its score; stability across quarters |
| **Model Performance** | Comparison table with intervals; PR/ROC curves; precision@k; performance per quarter; calibration; alert-budget view; impact regression; ablations, leakage experiment and asset-level check |
| **Data & Methodology** | Sources and snapshot, coverage, data dictionary, label rule and splits, leakage controls with measured evidence, models and the risk formula, limitations |

Every chart has a table view (expanders) and every page says whether its numbers are real data, synthetic
assets or model predictions. Before the pipeline has run, pages show empty states with the command to run.

## 4. Change the settings

Everything is in `config/project_config.yaml`:

| Setting | Effect | Re-run from stage |
|---|---|---|
| `study.horizon_days`, `study.splits` | Prediction horizon and periods | `dataset` |
| `models.*.grid` | Hyper-parameter grids | `train` |
| `synthetic_inventory.*` | Size and assumptions of the simulated organisation | `inventory` |
| `risk_scoring.exposure_factor`, `criticality_weight`, `impact_aggregation`, `categories` | The risk formula and category bands | `predict` |
| `risk_scoring.scoring_dates` | Dates for which assets are scored (a new date needs EPSS files: run `download` first) | `download`, then `dataset` |

After changing the study periods or horizon, the test set changes, and the earlier test results are
no longer comparable.

## 5. Run the tests

```bash
python -m pytest -q              # 93 tests; the tests of saved results are skipped if artifacts/ is empty
python scripts/smoke_test.py     # starts the launcher for this system and checks start-up, HTTP and Ctrl+C
```

## 6. Troubleshooting

| Problem | Fix |
|---|---|
| `Request failed (HTTP 403) ... retrying` during the NVD history download | NVD rate limit; the downloader waits and retries automatically. A free API key avoids most waits. |
| `EPSS file for ... is not on the server; trying the day before` | Normal for days missing on the EPSS server (e.g. 2024-12-01). |
| `Label windows ... end after the KEV snapshot` | The test period is newer than the downloaded KEV data. Download newer data or move the test period earlier. |
| `FileNotFoundError: ... Run: python -m src...` | A previous stage has not run yet; run the command shown. |
| Dashboard shows "Not evaluated yet" | Run the pipeline (at least up to `evaluate` and `predict`), then click **Reload results**. |
| Out of memory | Close other programs. The heaviest stages need about 3.5 GB. |
| `conda activate` fails in PowerShell | Run `conda init powershell` once and open a new terminal (or use the Anaconda PowerShell Prompt). |
| `running scripts is disabled on this system` | Start with `powershell -NoProfile -ExecutionPolicy Bypass -File .\run.ps1`; this affects only that one PowerShell process. |
| macOS: `Library not loaded: @rpath/libomp.dylib` | `brew install libomp` (XGBoost needs the OpenMP runtime). |
| `Port 8080 is already in use` | Stop the program named in the message (or use its dashboard if it is this project's); the launcher never stops other programs. |
| `.venv` does not start after a Python upgrade | Delete the `.venv` folder and start the launcher again. |
