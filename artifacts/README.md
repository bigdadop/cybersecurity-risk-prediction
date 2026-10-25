# Artifacts (pipeline outputs)

Everything here is re-created by `python -m src.services.pipeline`. The files are **committed** (23 MB,
no file larger than 4.6 MB), so a fresh copy of the repository can show the dashboard without the
40-minute rebuild ("results mode" of the launcher; README, "Saved results and data"). The dashboard
and the reports read only these files. A rebuild overwrites them; the numbers then change slightly
because the public sources change daily.

| Path | Stage | Content |
|---|---|---|
| `data_snapshot.json` | validate | Copy of `data/raw/manifest.json`: snapshot date, source URLs, download times and SHA-256 of every raw file used |
| `data_quality.json` | validate | Coverage and counts of the public data |
| `leakage_audit.json` | validate | Measured leakage paths in today's NVD snapshot |
| `data_dictionary.csv` | dictionary | Source, meaning, timing rule, preprocessing and limitations of every feature |
| `models/*.joblib`, `models/*.json` | train, regress | Fitted pipelines and their metadata; `training_summary.json` (grid, selection, calibration). XGBoost parts are stored in XGBoost's portable model format, so the files load on Windows, macOS and Linux (decision D29) |
| `evaluation/evaluation_summary.json` | evaluate | Test metrics of every method with bootstrap intervals and paired comparisons |
| `evaluation/metrics_summary.csv`, `metrics_per_cutoff.csv` | evaluate | Pooled and per-cutoff metrics |
| `evaluation/curves.json`, `calibration.json`, `confusion.json` | evaluate | Curve points, reliability bins, alert-budget and threshold confusion counts |
| `evaluation/ranking_agreement.csv`, `positive_ranks.csv`, `test_top_predictions.parquet` | evaluate | Agreement with CVSS/EPSS rankings, ranks of the real KEV additions, top predictions per cutoff |
| `evaluation/asset_semisynthetic_check.json` | evaluate | Asset-level check (real outcomes, synthetic assets) |
| `evaluation/leakage_experiment.json` | leakage | Naive-snapshot pipeline vs time-gated pipeline |
| `evaluation/regression_metrics.json` | regress | Impact regression metrics |
| `explainability/*` | explain | Global SHAP importance, stability, SHAP sample, explainer info |
| `risk/<date>_*.parquet`, `risk/scoring_summary.json` | predict | Asset rankings, open vulnerabilities, CVE predictions and explanations per scoring date |
| `figures/*.png` | explain, figures | Report figures |
| `run_manifest.json` | pipeline | Stage timings, package versions, configuration hash, data snapshot |
