# References

The research paper and interim report (whose reference lists were meant to be the starting point) were
not available during the build. The list below contains the sources actually used for this prototype.
Each entry was checked online on 2026-10-25 against the publisher, an official page or an authoritative
bibliographic record (noted in brackets). Page numbers are given only where they could be confirmed.

## Standards, catalogues and data sources

1. Joint Task Force Transformation Initiative. *Guide for Conducting Risk Assessments*. NIST Special
   Publication 800-30 Revision 1, September 2012. https://doi.org/10.6028/NIST.SP.800-30r1
   [csrc.nist.gov]
2. FIRST. *Common Vulnerability Scoring System v3.1: Specification Document*.
   https://www.first.org/cvss/specification-document (CVSS v3.1 equations as published by NVD:
   https://nvd.nist.gov/vuln-metrics/cvss/v3-calculator/v31/equations) [NVD equations page; the FIRST
   document itself was not opened]
3. NIST. *National Vulnerability Database* - CVE JSON 2.0 data feeds and APIs (CVE API, CVE Change
   History API). https://nvd.nist.gov/developers/vulnerabilities [nvd.nist.gov]
4. NIST. *NVD Program Transition Announcement* (analysis backlog from February 2024).
   https://nvd.nist.gov/general/news/nvd-program-transition-announcement [nvd.nist.gov]
5. CISA. *Binding Operational Directive 22-01: Reducing the Significant Risk of Known Exploited
   Vulnerabilities*, 3 November 2021, and the Known Exploited Vulnerabilities catalogue.
   https://www.cisa.gov/binding-operational-directive-22-01 [cisa.gov]
6. CISA. *Binding Operational Directive 26-04: Prioritizing Security Updates Based on Risk*, issued
   10 June 2026; replaces BOD 22-01 and BOD 19-02. Referenced by the KEV entries in the 2026 snapshot.
   [secondary sources only, e.g. SecurityWeek and law-firm summaries; check the directive on cisa.gov]
7. FIRST. *Exploit Prediction Scoring System (EPSS)* - daily scores. https://www.first.org/epss/
   [first.org]
8. OffSec. *Exploit Database* repository (files_exploits.csv index).
   https://gitlab.com/exploit-database/exploitdb [gitlab.com]

## Exploit prediction and vulnerability prioritisation

9. Jacobs, J., Romanosky, S., Edwards, B., Roytman, M., & Adjerid, I. (2021). Exploit Prediction Scoring
   System (EPSS). *Digital Threats: Research and Practice*, 2(3). Preprint: arXiv:1908.04856.
   [arXiv; FIRST EPSS page gives the journal, volume and issue]
10. Jacobs, J., Romanosky, S., Suciu, O., Edwards, B., & Sarabi, A. (2023). Enhancing Vulnerability
    Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights. *IEEE European
    Symposium on Security and Privacy Workshops (EuroS&PW) 2023*. arXiv:2302.14172. [arXiv; IEEE Xplore]
11. Allodi, L., & Massacci, F. (2014). Comparing Vulnerability Severity and Exploits Using Case-Control
    Studies. *ACM Transactions on Information and System Security*, 17(1). https://doi.org/10.1145/2630069
    [Utah TISSEC bibliography]
12. Bozorgi, M., Saul, L. K., Savage, S., & Voelker, G. M. (2010). Beyond Heuristics: Learning to Classify
    Vulnerabilities and Predict Exploits. *Proceedings of the 16th ACM SIGKDD International Conference on
    Knowledge Discovery and Data Mining (KDD '10)*, pp. 105-113. [Google Research publication page]
13. Sabottke, C., Suciu, O., & Dumitraș, T. (2015). Vulnerability Disclosure in the Age of Social Media:
    Exploiting Twitter for Predicting Real-World Exploits. *24th USENIX Security Symposium*,
    pp. 1041-1056. [usenix.org]
14. Elbaz, C., Rilling, L., & Morin, C. (2020). Fighting N-Day Vulnerabilities with Automated CVSS Vector
    Prediction at Disclosure. *Proceedings of the 15th International Conference on Availability,
    Reliability and Security (ARES 2020)*. https://doi.org/10.1145/3407023.3407038 [HAL archive; UCSD
    library record]

## Machine learning methods

15. Breiman, L. (2001). Random Forests. *Machine Learning*, 45(1), 5-32.
    https://doi.org/10.1023/A:1010933404324 [bibliographic records]
16. Chen, T., & Guestrin, C. (2016). XGBoost: A Scalable Tree Boosting System. *Proceedings of the 22nd
    ACM SIGKDD International Conference on Knowledge Discovery and Data Mining (KDD '16)*.
    https://doi.org/10.1145/2939672.2939785 [arXiv:1603.02754]
17. Pedregosa, F., et al. (2011). Scikit-learn: Machine Learning in Python. *Journal of Machine Learning
    Research*, 12(85), 2825-2830. [jmlr.org]
18. Platt, J. (1999). Probabilistic Outputs for Support Vector Machines and Comparisons to Regularized
    Likelihood Methods. In A. Smola, P. Bartlett, B. Schölkopf & D. Schuurmans (Eds.), *Advances in Large
    Margin Classifiers* (pp. 61-74). MIT Press. (Some records list 2000.) [course material and citations]
19. Saito, T., & Rehmsmeier, M. (2015). The Precision-Recall Plot Is More Informative than the ROC Plot
    When Evaluating Binary Classifiers on Imbalanced Datasets. *PLOS ONE*, 10(3), e0118432.
    https://doi.org/10.1371/journal.pone.0118432 [PubMed Central]

## Explainability

20. Lundberg, S. M., & Lee, S.-I. (2017). A Unified Approach to Interpreting Model Predictions. *Advances in
    Neural Information Processing Systems 30 (NeurIPS 2017)*. [papers.nips.cc]
21. Lundberg, S. M., Erion, G., Chen, H., et al. (2020). From local explanations to global understanding
    with explainable AI for trees. *Nature Machine Intelligence*, 2, 56-67. [Mount Sinai scholar record]

## Machine learning in security: pitfalls and datasets

22. Arp, D., Quiring, E., Pendlebury, F., Warnecke, A., Pierazzi, F., Wressnegger, C., Cavallaro, L., &
    Rieck, K. (2022). Dos and Don'ts of Machine Learning in Computer Security. *31st USENIX Security
    Symposium*. [usenix.org]
23. Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward Generating a New Intrusion Detection
    Dataset and Intrusion Traffic Characterization. *Proceedings of the 4th International Conference on
    Information Systems Security and Privacy (ICISSP 2018)*, pp. 108-116.
    https://doi.org/10.5220/0006639801080116 [SciTePress]
24. Engelen, G., Rimmer, V., & Joosen, W. (2021). Troubleshooting an Intrusion Detection Dataset: the
    CICIDS2017 Case Study. *2021 IEEE Security and Privacy Workshops (SPW)*, pp. 7-12.
    https://doi.org/10.1109/SPW53761.2021.00009 [KU Leuven / imec records]

## How the published findings relate to this project

* EPSS (9, 10) estimates exploitation **activity** in the next 30 days. This project predicts **KEV listing**
  within 90 days and uses EPSS both as an input feature and as a baseline. Its result that EPSS ranks KEV
  additions poorly applies to this task only, not to EPSS's own target.
* Allodi & Massacci (11) found that prioritising by CVSS alone performs close to random for predicting
  exploitation. This project's CVSS baseline also ranks future KEV additions poorly (test ROC-AUC 0.67).
  That is an independent observation on different data, not a replication.
* Arp et al. (22) motivated the temporal splits, the leakage audit, the reporting of the base rate and
  the use of PR-AUC.
