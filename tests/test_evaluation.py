"""Evaluation metrics: edge cases, ties and the bootstrap."""

import numpy as np
import pytest
from sklearn.metrics import average_precision_score, roc_auc_score

from src.models.evaluate import (brier_score, calibration_bins, confusion_at_budget, positive_bootstrap,
                                 precision_recall_at_k, safe_pr_auc, safe_roc_auc)


def test_auc_is_none_when_only_one_class():
    assert safe_roc_auc([0, 0, 0], [0.1, 0.2, 0.3]) is None
    assert safe_pr_auc([0, 0, 0], [0.1, 0.2, 0.3]) is None
    assert safe_roc_auc([], []) is None


def test_auc_matches_sklearn():
    labels = [0, 1, 0, 1, 0, 0]
    scores = [0.1, 0.9, 0.3, 0.4, 0.5, 0.2]
    assert safe_roc_auc(labels, scores) == pytest.approx(roc_auc_score(labels, scores))
    assert safe_pr_auc(labels, scores) == pytest.approx(average_precision_score(labels, scores))


def test_precision_at_k_without_ties():
    labels = [1, 0, 1, 0, 0]
    scores = [0.9, 0.8, 0.7, 0.2, 0.1]
    precision, recall, hits = precision_recall_at_k(labels, scores, 2)
    assert (precision, recall, hits) == (0.5, 0.5, 1.0)


def test_precision_at_k_counts_ties_fairly():
    # Four CVEs share the top score and two of them are positive. With k=2 a random
    # order of the tied CVEs gives 2 * (2/4) = 1 expected hit.
    labels = [1, 1, 0, 0, 0]
    scores = [9.8, 9.8, 9.8, 9.8, 5.0]
    precision, recall, hits = precision_recall_at_k(labels, scores, 2)
    assert hits == pytest.approx(1.0)
    assert precision == pytest.approx(0.5)
    assert recall == pytest.approx(0.5)


def test_precision_at_k_larger_than_data_and_no_positives():
    precision, recall, hits = precision_recall_at_k([0, 0], [0.5, 0.1], 10)
    assert precision == 0.0 and hits == 0.0 and recall is None


def test_bootstrap_without_resampling_equals_sklearn():
    rng = np.random.default_rng(1)
    labels = (rng.random(2000) < 0.05).astype(int)
    scores = rng.random(2000) + labels * 0.3
    scores[:50] = 0.5  # ties between positives and negatives
    identity = [np.arange(int(labels.sum()))]  # every positive exactly once
    result = positive_bootstrap(labels, {"m": scores}, n_samples=1, seed=0, draws=identity)
    assert result["m"]["pr_auc"][0] == pytest.approx(average_precision_score(labels, scores), rel=1e-9)
    assert result["m"]["roc_auc"][0] == pytest.approx(roc_auc_score(labels, scores), rel=1e-9)


def test_bootstrap_is_paired_and_reproducible():
    rng = np.random.default_rng(2)
    labels = (rng.random(1000) < 0.05).astype(int)
    good = rng.random(1000) + labels
    bad = rng.random(1000)
    first = positive_bootstrap(labels, {"good": good, "bad": bad}, n_samples=50, seed=7)
    second = positive_bootstrap(labels, {"good": good, "bad": bad}, n_samples=50, seed=7)
    assert np.array_equal(first["good"]["pr_auc"], second["good"]["pr_auc"])
    assert (first["good"]["roc_auc"] > first["bad"]["roc_auc"]).mean() > 0.95


def test_calibration_bins_and_brier():
    labels = np.array([0] * 90 + [1] * 10)
    probabilities = np.linspace(0, 0.2, 100)
    bins, ece = calibration_bins(labels, probabilities, n_bins=5)
    assert sum(b["count"] for b in bins) == 100
    assert sum(b["positives"] for b in bins) == 10
    assert ece >= 0
    assert brier_score([0, 1], [0.0, 1.0]) == 0.0
    assert brier_score([0, 1], [1.0, 0.0]) == 1.0


def test_confusion_at_budget():
    counts = confusion_at_budget([1, 0, 1, 0], [0.9, 0.8, 0.1, 0.0], budget=2)
    assert counts == {"tp": 1, "fp": 1, "fn": 1, "tn": 1}
