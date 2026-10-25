# Viva preparation

Short, accurate answers to the questions an examiner is likely to ask. Numbers come from the run on
the 2026-10-25 data snapshot (`reports/experiment_results.md`).

## The project in two minutes

Security teams face nearly 300 new CVEs a day (86,424 were published in 2026 up to 25 October) but can
patch only a fraction. Severity scores (CVSS) say how bad a vulnerability *could* be, not whether
attackers will actually use it. We built a workflow with five parts:

1. It combines public vulnerability data: NVD, CISA's Known Exploited Vulnerabilities catalogue, EPSS
   and Exploit-DB.
2. It predicts which CVEs are likely to gain public evidence of exploitation in the next 90 days.
3. It combines that likelihood with impact into a risk score per asset.
4. It ranks the assets.
5. It explains each prediction with SHAP.

The models were trained on 2022-2023, chosen on 2024 and tested once on 2025-2026. The selected XGBoost
model ranks future KEV additions much better than CVSS or EPSS on this task (test PR-AUC 0.0044 vs 0.0008
for EPSS; ROC-AUC 0.89 vs 0.66). Absolute precision is low, though: about 2 of the top 100 CVEs per
quarter are later listed. Because no public data links real assets to incidents, the asset level runs on
a clearly labelled synthetic organisation.

## 1. Why is the project needed?

The CVE flood keeps growing: 2026 had 86,424 new CVEs by late October, against 25,073 in 2022. Teams must
choose what to fix first. NIST SP 800-30 frames risk as a function of likelihood and impact, but in
practice the inputs (severity, exploit availability, threat intelligence, asset context) are assessed
separately. The project integrates them into one transparent, explainable ranking.

## 2. Why is CVSS alone not enough?

* CVSS base scores describe technical severity, not the probability of exploitation.
* About 1 in 10,000 eligible CVEs is added to KEV per quarter, yet thousands share a score of 9.8.
* Our CVSS baseline put **none** of the later KEV additions into the top 100 per quarter (0 of 700
  reviews); its ROC-AUC was 0.67.
* Allodi & Massacci (2014) also found CVSS-based prioritisation close to random for predicting
  exploitation.

## 3. Why machine learning?

The signals interact: vendor history, exploit availability, age, EPSS trends, weakness type. A gradient-
boosted tree model learns these interactions from data instead of fixed rules, can be re-trained as
attacker behaviour changes, and gives probabilities that can be calibrated and explained. We still compare
against simple baselines (CVSS, EPSS, logistic regression) to show that the complexity is worth it.

## 4. Classification vs regression

* **Classification** predicts a category or probability. Here: *will this CVE be added to KEV within 90
  days?* The output is a probability between 0 and 1, evaluated with PR-AUC, ROC-AUC and precision@k.
* **Regression** predicts a number. Here: *the CVSS v3.x impact sub-score (0-6)* from the description
  text, used when a CVE has no score yet. It is evaluated with RMSE and MAE: test RMSE 1.03 against 1.43
  for always predicting the average.

## 5. Why is asset-level prediction hard?

To learn "which assets get compromised" we would need many organisations' inventories, their
vulnerabilities and their incident histories, time-stamped. These are confidential. A KEV listing says a
vulnerability is exploited *somewhere*, not that *your* server was attacked. So we validate the
CVE-level model on real data, then apply it to a synthetic inventory to demonstrate the asset ranking. We
never claim asset-level accuracy.

## 6. Why time-based evaluation?

In deployment we predict the future from the past. A random split would let the model learn from 2026
patterns and be tested on 2022, which is impossible in practice.

* **Time-respecting design:** quarterly cutoffs; train 2022-2023, validation 2024, test 2025-2026.
* **Features before the cutoff only:** every feature uses information dated before its cutoff.
* **NVD data is time-gated.** NVD often analyses or re-scores a CVE right after CISA lists it.
  72% of old KEV CVEs have a CVSS v3 score that NVD added later, against 1% of other old CVEs. Today's
  snapshot therefore "knows the future".
* **Automated check:** a test changes all data dated on or after the cutoff and checks that the features
  do not change.

## 7. Why does class imbalance matter?

Only about 0.01% of eligible CVEs are positive. A model that always says "no" is 99.99% accurate and
useless. So we:

* use PR-AUC and precision/recall at k instead of accuracy;
* report the base rate (random PR-AUC = 0.0001);
* down-sample negatives only in training, with weights that keep the true balance;
* never sample validation or test.

## 8. How does SHAP work (practically)?

SHAP comes from game theory (Shapley values). For one prediction it shares out the difference between
the model's output and its average output among the features, so that the contributions add up exactly.
We check this: the error is about 2e-5. For trees, TreeExplainer computes these values exactly and fast.

* **Global importance:** the mean |SHAP| over many CVEs. The top features are the EPSS score, CVE age,
  and the KEV history of the same CNA, product and vendor.
* **Local explanation:** for one CVE, which features pushed its score up or down.
* **What SHAP is not:** it explains the *model*, not the world. It is attribution, not causation; it does
  not prove that a feature causes exploitation or explain why an attack happened.

## 9. How is the risk score calculated? (worked example)

Risk = 100 × L × I, where both L and I lie between 0 and 1.

* L = exposure × (1 − ∏(1 − p<sub>i</sub>)): p<sub>i</sub> is the model's probability for each open CVE,
  or 1.0 if the CVE is already in KEV; exposure is 1.0 for internet-facing assets and 0.5 for internal.
* I = criticality weight (tier 1-4 → 0.25-1.0) × the probability-weighted technical impact (CVSS impact
  sub-score / 6).

**VPN-003** (synthetic VPN gateway, internet-facing, criticality 4) has 2 open Citrix NetScaler CVEs:
one already in KEV (p = 1, impact 5.9/6 = 0.983) and one with p = 0.0008. Then:

* L = 1.0 × (1 − (1 − 1)(1 − 0.0008)) = 1.0
* T ≈ 0.983, so I = 1.0 × 0.983 = 0.983
* Risk = 100 × 1.0 × 0.983 = **98.3**, which is Critical and rank 1.

**DB-012** (internal database server, criticality 4, also with one KEV-listed open CVE) has L = 0.5 ×
1 = 0.5, I = 0.988, risk 49.4. That is **High**, just below the Critical band, because of the exposure
assumption.

Exposure factors, criticality weights and category bands are **our assumptions** and are configurable.
They are not an industry standard.

## 10. What do the experiments demonstrate?

* On 2025-2026 data the selected model ranks future KEV additions far better than CVSS and EPSS:
  * PR-AUC 0.0044 vs 0.0008 (EPSS) and 0.0002 (CVSS);
  * the paired bootstrap interval of the difference to EPSS is +0.0019 to +0.0069;
  * the median rank of real KEV additions is about 9,100 vs 50,000 (EPSS) out of ~300,000.
* Tree ensembles beat logistic regression (ROC-AUC 0.89 vs 0.83); random forest and XGBoost are roughly
  tied.
* EPSS is still more precise in the top 10 (4.3% vs 1.4%), and it beat the model at 2 of 7 test
  quarters. Results vary a lot from quarter to quarter.
* Removing EPSS features hurts the most, which shows that integrating sources adds value. Re-training on
  more recent data helps, which shows drift.
* The impact regression from text works: RMSE 1.03 vs 1.43 for the mean baseline.

## 11. What can the system NOT demonstrate?

* **Real asset-level accuracy:** the asset inventory is synthetic.
* **That a high score means an attack:** the label is KEV listing, a proxy, and KEV is incomplete.
* **High precision:** about 98% of the top-100 CVEs per quarter were not listed within 90 days.
* **Accurate probabilities in absolute terms:** they were about 3× too high in the test period.
* **Causation, from SHAP.**
* **Statistical significance:** the bootstrap intervals cover only the uncertainty from few positives.

## 12. What is the contribution?

Not a new algorithm. The contribution is an **integrated, leakage-aware, explainable workflow** with
these parts:

* time-gated features from several public sources (with a measured leakage audit);
* a CVE-level likelihood model evaluated honestly over time against CVSS and EPSS;
* an impact regression for unscored CVEs;
* a documented, configurable likelihood × impact score for asset ranking;
* SHAP explanations;
* a dashboard that labels real, synthetic and model-generated data.

The main limitations are the proxy label, the synthetic asset level and low absolute precision.

## Likely follow-up questions

| Question | Short answer |
|---|---|
| Why KEV as the label? | It is the only public, dated, authoritative record of exploitation in the wild per CVE. |
| Why not use EPSS as the label? | EPSS is itself a model's prediction; using it as ground truth would train us to copy EPSS. |
| Why 90 days? | A quarterly patch-planning cycle; non-overlapping windows with quarterly cutoffs. |
| Why XGBoost? | Highest validation PR-AUC under a rule fixed before testing; handles missing values and interactions. |
| Isn't validation PR-AUC (0.022) much higher than test (0.0044)? | Yes: there are only 85 validation positives, selection is noisy and the data drifts. We report both. |
| Why calibrate? | The asset score multiplies and combines probabilities, so their scale matters. Our first calibration had a bug (fitted on the probability scale); we found it in the calibration plot, fixed it (log-odds) and documented both results (D13). |
| What is leakage, and did you find any? | Using information not available at prediction time. We measured two real leaks in NVD data and gated them. Interestingly, the naive pipeline did not score higher here, because the form of the leak changed over time; the gating is still required for validity. |
| Why is CICIDS2017 not used? | Its rows are 2017 lab network flows with no CVE or asset link; joining them would invent a relationship. |
| How do you handle missing values? | Median imputation plus "was missing" indicators, fitted on training data; categories are one-hot with an "infrequent" bucket. |
| Can the model be gamed or go stale? | It drifts: re-training on newer data helped (test PR-AUC 0.0075 with train + validation). In practice it should be re-trained every quarter. |
| What would you do with more time? | Real asset data from a partner organisation, more exploitation sources, quarterly re-training, a conformal or Bayesian uncertainty layer, and evaluation of the asset ranking with real incidents. |
