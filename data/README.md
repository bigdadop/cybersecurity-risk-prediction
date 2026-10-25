# Data folder

Everything in this folder is created by the pipeline. What is stored in Git (see `.gitignore`):

* **Committed:**
  * `synthetic/`, the synthetic inventory (2 MB);
  * `processed/dataset_summary.json`, which the dashboard reads.
* **Not committed:** `raw/`, `interim/` and the rest of `processed/`.
  * They are third-party data with their own terms.
  * Together they are about 470 MB.
  * They change daily.

  They are downloaded or rebuilt when needed. `artifacts/data_snapshot.json` (committed) records the
  exact snapshot behind the saved results.

| Folder | Created by | Content |
|---|---|---|
| `raw/` | `python -m src.data.download` | Public downloads, unchanged: `nvd/` (yearly CVE feeds + CNA list), `nvd_history/` ("Initial Analysis" events), `kev/`, `epss/` (40 daily files), `exploitdb/` (CSV index only), and `manifest.json` (snapshot date, URLs, download times, SHA-256) |
| `interim/` | `python -m src.data.ingest` | Tidy Parquet tables: `cves`, `cve_products`, `nvd_analysis`, `kev`, `exploitdb`, `cna_names` |
| `processed/` | `python -m src.data.dataset` | `train.parquet` (sampled), `validation/` and `test/` (one complete file per cutoff), `scoring/` (asset-scoring dates), `dataset_summary.json` |
| `synthetic/` | `python -m src.data.synthetic_inventory` | **SYNTHETIC** asset inventory: `assets.csv`, `asset_software.csv`, `asset_vulnerabilities.parquet` |

## Sources and terms

| Source | Where | Notes |
|---|---|---|
| NVD (NIST) | https://nvd.nist.gov/vuln/data-feeds, https://services.nvd.nist.gov | Public U.S. government data; NVD terms of use apply. Optional free API key speeds up the history download (`NVD_API_KEY`, see `.env.example`). |
| CISA KEV | https://www.cisa.gov/known-exploited-vulnerabilities-catalog | Public U.S. government data. |
| FIRST EPSS | https://www.first.org/epss/ (files: https://epss.empiricalsecurity.com) | Free to use; please cite EPSS (see `reports/references.md`). |
| Exploit-DB | https://gitlab.com/exploit-database/exploitdb | Only `files_exploits.csv` (an index of dates and CVE codes) is downloaded; no exploit code. |

Sizes (snapshot 2026-10-25): raw ≈ 300 MB, interim ≈ 120 MB, processed ≈ 100 MB.

## Reproducing the same numbers

The public sources change every day. To reproduce the reported results exactly, keep `raw/` (and its
`manifest.json`) and run the pipeline with `--skip-download`. Running `python -m src.data.download --refresh`
starts a new snapshot, and the results will then differ slightly.

## Synthetic data warning

`synthetic/` describes a **simulated organisation**. The CVEs and products are real, but the assets,
installed versions, patch delays, exposure, criticality and security controls are generated (seed 42)
from documented assumptions (`config/project_config.yaml`, `src/data/synthetic_inventory.py`). Results
computed on it demonstrate the workflow; they are not evidence of real-world accuracy.
