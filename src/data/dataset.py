"""Build the modelling datasets (data/processed) from the interim tables.

Files written:
  train.parquet                       all positives + a random sample of negatives per
                                      cutoff (rate from the config); each negative gets
                                      sample_weight = 1 / rate so the weighted data keeps
                                      the real class balance
  validation/cutoff=YYYY-MM-DD.parquet  EVERY eligible CVE (no sampling), one file per cutoff
  test/cutoff=YYYY-MM-DD.parquet        EVERY eligible CVE (no sampling), one file per cutoff
  scoring/<name>.parquet              every eligible CVE on each asset-scoring date
  dataset_summary.json                eligible CVEs, positives and prevalence per cutoff

Run:  python -m src.data.dataset
"""

import json

import numpy as np
import pandas as pd

from src.config import all_cutoffs, load_config, project_path
from src.data.feature_engineering import build_features_at, load_epss_for_cutoff, prepare_static_features
from src.data.ingest import load_interim_tables, load_manifest
from src.data.labels import (check_label_windows_complete, check_split_order, label_window_end,
                             make_labels)
from src.data.validate import validate_model_frame
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)


def kev_complete_until(manifest):
    """First day NOT covered by the downloaded KEV catalogue (release day + 1)."""
    released = pd.Timestamp(manifest["sources"]["kev"]["date_released"])
    if released.tzinfo is not None:
        released = released.tz_convert(None)
    return released.normalize() + pd.Timedelta(days=1)


def scoring_dates(config, manifest):
    """{name: date} for the asset-ranking dates ('latest' = the data snapshot day)."""
    dates = {}
    for name, value in config["risk_scoring"]["scoring_dates"].items():
        dates[name] = pd.Timestamp(manifest["snapshot_date"]) if value == "latest" else pd.Timestamp(value)
    return dates


def sample_negatives(frame, rate, seed):
    """Keep every positive and a random `rate` share of negatives (reproducible)."""
    rng = np.random.default_rng(seed)
    keep = frame["label"].eq(1).to_numpy() | (rng.random(len(frame)) < rate)
    sampled = frame[keep].copy()
    sampled["sample_weight"] = np.where(sampled["label"].eq(1), 1.0, 1.0 / rate)
    return sampled


def build_cutoff(cutoff, static, tables, raw_dir, manifest, config, with_labels=True, include_known_exploited=False):
    epss_now, epss_month_ago = load_epss_for_cutoff(raw_dir, manifest, cutoff)
    frame = build_features_at(cutoff, static, tables, epss_now, epss_month_ago, config, include_known_exploited)
    if with_labels:
        frame["label"] = make_labels(frame["cve_id"], tables["kev"], cutoff, config["study"]["horizon_days"]).to_numpy()
    else:
        frame["label"] = np.nan  # the outcome window has not finished yet
    return frame


def run_build_datasets(config):
    tables = load_interim_tables(config)
    manifest = load_manifest(config)
    raw_dir = project_path(config, "raw")
    out_dir = project_path(config, "processed")
    for folder in ("validation", "test"):
        (out_dir / folder).mkdir(parents=True, exist_ok=True)
    (out_dir / "scoring").mkdir(parents=True, exist_ok=True)

    horizon = config["study"]["horizon_days"]
    rate = config["study"]["negative_sample_rate"]
    seed = config["project"]["random_seed"]
    splits = all_cutoffs(config)
    complete_until = kev_complete_until(manifest)

    # Guard rails: time order between splits, and only complete label windows.
    check_split_order(splits, horizon)
    check_label_windows_complete([c for cutoffs in splits.values() for c in cutoffs], horizon, complete_until)

    static = prepare_static_features(tables, config)
    summary = {"horizon_days": horizon, "negative_sample_rate": rate, "kev_complete_until": f"{complete_until:%Y-%m-%d}",
               "snapshot_date": manifest["snapshot_date"], "cutoffs": []}

    for split_name, cutoffs in splits.items():
        sampled_frames = []
        for cutoff in cutoffs:
            frame = build_cutoff(cutoff, static, tables, raw_dir, manifest, config)
            validate_model_frame(frame, config, require_label=True)
            positives = int(frame["label"].sum())
            summary["cutoffs"].append({
                "split": split_name, "cutoff": f"{cutoff:%Y-%m-%d}",
                "label_window_end": f"{label_window_end(cutoff, horizon) - pd.Timedelta(days=1):%Y-%m-%d}",
                "eligible_cves": len(frame), "positives": positives,
                "prevalence": positives / len(frame) if len(frame) else None,
            })
            log.info("%-10s cutoff %s: %7d eligible CVEs, %3d added to KEV in the next %d days",
                     split_name, f"{cutoff:%Y-%m-%d}", len(frame), positives, horizon)
            if split_name == "train":
                sampled_frames.append(sample_negatives(frame, rate, seed + cutoff.toordinal()))
            else:
                # Validation and test are never sampled, so their metrics are exact.
                frame["sample_weight"] = 1.0
                frame.to_parquet(out_dir / split_name / f"cutoff={cutoff:%Y-%m-%d}.parquet", index=False)
        if sampled_frames:
            data = pd.concat(sampled_frames, ignore_index=True)
            data.to_parquet(out_dir / f"{split_name}.parquet", index=False)
            log.info("Saved %s.parquet: %d rows (%d positives)", split_name, len(data), int(data["label"].sum()))

    # Asset-scoring dates: every published CVE (already-known KEV entries included and
    # flagged); labels only if the outcome window is already complete.
    summary["scoring_dates"] = {}
    for name, date in scoring_dates(config, manifest).items():
        complete = label_window_end(date, horizon) <= complete_until
        frame = build_cutoff(date, static, tables, raw_dir, manifest, config, with_labels=complete,
                             include_known_exploited=True)
        frame.loc[frame["known_exploited"] == 1, "label"] = np.nan  # not part of the prediction task
        frame["sample_weight"] = 1.0
        frame.to_parquet(out_dir / "scoring" / f"{name}.parquet", index=False)
        eligible = frame[frame["known_exploited"] == 0]
        summary["scoring_dates"][name] = {"date": f"{date:%Y-%m-%d}", "eligible_cves": len(eligible),
                                          "known_exploited_cves": int(frame["known_exploited"].sum()),
                                          "outcome_known": bool(complete),
                                          "positives": int(eligible["label"].sum()) if complete else None}
        log.info("Scoring date '%s' (%s): %d eligible CVEs (+%d already in KEV), outcomes %s", name,
                 f"{date:%Y-%m-%d}", len(eligible), int(frame["known_exploited"].sum()),
                 "known" if complete else "not yet known")

    (out_dir / "dataset_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def split_files(config, split_name):
    """Per-cutoff files of the validation or test split (oldest first)."""
    files = sorted((project_path(config, "processed") / split_name).glob("cutoff=*.parquet"))
    if not files:
        raise FileNotFoundError(f"No files in data/processed/{split_name}. Run: python -m src.data.dataset")
    return files


def load_split(config, split_name, columns=None):
    """Load the sampled train split, or all cutoffs of the full validation/test split."""
    if split_name == "train":
        path = project_path(config, "processed") / "train.parquet"
        if not path.exists():
            raise FileNotFoundError(f"{path} not found. Run: python -m src.data.dataset")
        return pd.read_parquet(path, columns=columns)
    return pd.concat([pd.read_parquet(f, columns=columns) for f in split_files(config, split_name)], ignore_index=True)


def test_cutoff_files(config):
    return split_files(config, "test")


def main():
    setup_logging()
    run_build_datasets(load_config())


if __name__ == "__main__":
    main()
