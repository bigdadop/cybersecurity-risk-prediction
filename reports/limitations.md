# Limitations

An honest list of what this prototype cannot show, why, and what it would take to address each point.

## 1. What the system cannot demonstrate

| Limitation | Why | Consequence | What would address it |
|---|---|---|---|
| **No validated asset-level prediction** | No public dataset links organisational assets, their vulnerabilities and later incidents | Asset rankings are a demonstration on a synthetic inventory, not evidence of real-world accuracy | Historical asset inventories, scanner results and incident records from a real organisation (with permission) |
| **The label is a proxy** | "Added to CISA KEV within 90 days" = public evidence of exploitation somewhere | Predicts when the security community confirms exploitation, not compromise of a specific asset | Organisation-specific incident data; additional exploitation-evidence sources |
| **Incomplete negatives** | KEV needs a CVE ID, reliable evidence and remediation guidance; it is US-focused | Some "negatives" were exploited but never listed; precision is understated by an unknown amount, and recall is measured only against listed CVEs | Combining several exploitation sources (vendor advisories, threat intelligence feeds) |
| **Low absolute precision** | About 1 in 10,000 eligible CVEs is listed per quarter | Even the selected model's top 100 contains only about 2 future KEV additions on average | Treat the model as a re-ranking aid, not a detector; combine with asset context |
| **Impact is technical, not business impact** | No public data on incident cost per asset | Impact = CVSS v3.x impact sub-score × an assumed criticality weight | Business impact assessments, asset valuation |
| **Risk formula is application-defined** | Exposure factors, criticality weights, the independence assumption and the category thresholds are assumptions | Rankings depend on these settings (all configurable in `config/project_config.yaml`) | Calibrate the settings with an organisation's own data and expert review |

## 2. Data limitations

* **Temporal drift.** Four changes occurred during the study period:
  * the 2022 KEV build-out (back-filling old CVEs);
  * NVD's 2024 analysis backlog;
  * a large increase in Linux-kernel CVEs since 2024;
  * EPSS model changes (v3 in 2023, v4 in 2025).

  The calibrated probabilities were about 3× too high in the test period, and performance varied strongly
  from quarter to quarter.
* **Residual leakage risk.** NVD analysis dates are reconstructed from change-history events. Two things
  cannot be fully reconstructed: CVSS values edited in later re-analyses, and description edits made
  after the cutoff (for example a later added "exploited in the wild" sentence). Product and CWE data
  showed no measurable presence gap; CWE specificity is slightly higher for KEV CVEs (68.7% vs 57.7%).
* **Removed KEV entries** are not in the current catalogue and cannot be used.
* **Exploit-DB** covers only part of public exploit code, and its activity has declined in recent years.
  The Exploit-DB ablation did not reduce test performance.
* **EPSS** is designed for 30-day exploitation activity, not KEV listing within 90 days. The comparison
  measures EPSS on *this* task only, and one daily file (2024-12-01) was missing and replaced by the day
  before.
* **Snapshot dependence.** Re-downloading later changes the data (NVD records are updated daily), so
  numbers can differ slightly. Results are reproducible with the cached `data/raw/` files and the
  manifest.

## 3. Evaluation limitations

* **Few positives.**
  * Validation has 85 positives; each test quarter has 22-37.
  * Model selection on validation PR-AUC is noisy: the selected model scored 0.022 on validation and
    0.0044 on test.
  * The bootstrap intervals only cover sampling of positives (negatives fixed). They do not cover
    correlation between quarters and are not a formal significance test.
* **Ablations and sensitivity runs** are single runs without intervals; differences of a few thousandths
  in PR-AUC are within the noise level.
* **Leakage experiment:** in this run the naive (leaky) pipeline did not score higher. This does not mean
  leakage is harmless; the naive numbers could not have been achieved on the cutoff dates.
* **The semi-synthetic asset check** has only 8 distinct CVEs causing hits; it checks the aggregation
  logic, not real accuracy.

## 4. Modelling limitations

* **Independence assumption** in 1 − ∏(1 − p): vulnerabilities on one asset are not independent, so
  asset likelihoods with many open CVEs are likely overstated.
* **Synthetic inventory realism:**
  * every vulnerable version is simplified to "applies with probability 0.35";
  * patching follows simple distributions;
  * KEV-listed CVEs are not patched faster;
  * browsers are not auto-updated.
* **Explanations** describe the model, not causes. Strongly correlated features (for example EPSS score
  and percentile) share credit in ways that are hard to interpret individually.
* **The impact regression** shrinks toward the mean: it under-estimates severe and over-estimates mild
  impacts.

## 5. Risks of using the scores

* **False positives** cost analyst time and can crowd out other work. At a budget of 100 CVEs per quarter,
  98% of reviewed CVEs were not listed within 90 days.
* **False negatives** are vulnerabilities that were later known-exploited but ranked low (the selected
  model's median rank for them was about 9,100 out of ~300,000). They must be covered by other controls:
  KEV monitoring, vendor advisories and patching discipline.
* **Over-trust:** a numeric score can look more certain than it is. The dashboard shows data provenance
  (real, synthetic or model output) and caveats on every page.
* **Decision support only:** the system never applies changes automatically and must not replace analyst
  judgement or mandated processes (for example CISA directives for U.S. federal agencies).

## 6. Platform limitations

* **Where it was run:**
  * the full pipeline (download to report) ran only on Linux;
  * on Windows and macOS, the launchers, the dashboard and the tests run in GitHub Actions on a fresh
    checkout, using the committed results;
  * `FORCE_PIPELINE=1` (a complete rebuild) has not been run on Windows or macOS.
* **Not verified at all:**
  * Windows 10/11 desktop editions (CI uses Windows Server 2025);
  * Intel Macs (the wheels exist);
  * Windows on ARM;
  * Python 3.13 on Windows and macOS;
  * a Ctrl+C keypress in a Windows console (CI sends Ctrl+Break);
  * double-clicking `run.command` in Finder.
* **macOS:** needs the Homebrew OpenMP runtime (`brew install libomp`) for XGBoost.
* **Python:** only 3.12 and 3.13; the pinned packages have no wheels for 3.11.
* **The dashboard is Streamlit's development server:**
  * it has no authentication;
  * it binds to `127.0.0.1` by default;
  * `HOST=0.0.0.0` exposes it to the local network.

## 7. Scope exclusions (by design)

No live connection to organisational systems, no network scanning, no exploit code (only the Exploit-DB
index), no automatic remediation, no authentication, databases or cloud services.
