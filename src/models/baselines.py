"""Simple, non-ML ranking baselines that the models must be compared with.

  cvss_ranking : rank CVEs by their CVSS base score known at the cutoff
                 (v3.x if available, otherwise v2). This is how many teams prioritise.
  epss_ranking : rank CVEs by the EPSS probability published the day before the cutoff.

Both use exactly the same eligible CVEs and the same "known before the cutoff" data as
the models. CVEs without a score get -1, so they are ranked last.
"""

import numpy as np


def cvss_ranking_score(frame):
    score = frame["cvss3_base"].fillna(frame["cvss2_base"])
    return score.fillna(-1.0).to_numpy(dtype=float)


def epss_ranking_score(frame):
    return frame["epss_score"].fillna(-1.0).to_numpy(dtype=float)


def random_score(frame, seed=0):
    """Reference point only: a random ranking (expected PR-AUC = prevalence)."""
    return np.random.default_rng(seed).random(len(frame))


BASELINES = {
    "cvss_ranking": cvss_ranking_score,
    "epss_ranking": epss_ranking_score,
}
