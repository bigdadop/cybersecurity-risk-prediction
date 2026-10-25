"""Load the pipeline's saved outputs (artifacts/) for the dashboard.

Every loader returns None (or an empty table) when a file does not exist yet, so the
dashboard can show an honest "not run yet" message instead of crashing - and never
fills the gap with made-up numbers. Results are cached; the "Reload results" button
in the sidebar clears the cache after you re-run the pipeline.
"""

import json
from pathlib import Path

import pandas as pd
import streamlit as st
import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = PROJECT_ROOT / "artifacts"
CONFIG_FILE = PROJECT_ROOT / "config" / "project_config.yaml"


def artifact_path(relative):
    return ARTIFACTS / relative


@st.cache_data(show_spinner=False)
def read_json(relative):
    path = artifact_path(relative)
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


@st.cache_data(show_spinner=False)
def read_table(relative):
    """Read a CSV or Parquet artifact; None if it does not exist."""
    path = artifact_path(relative)
    if not path.exists():
        return None
    return pd.read_parquet(path) if path.suffix == ".parquet" else pd.read_csv(path)


@st.cache_data(show_spinner=False)
def read_config():
    if not CONFIG_FILE.exists():
        return {}
    return yaml.safe_load(CONFIG_FILE.read_text(encoding="utf-8")) or {}


@st.cache_data(show_spinner=False)
def read_dataset_summary():
    path = PROJECT_ROOT / "data" / "processed" / "dataset_summary.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


@st.cache_data(show_spinner=False)
def read_raw_manifest():
    """The data-snapshot record: data/raw/manifest.json, or the copy stored with the results
    (artifacts/data_snapshot.json) when the raw data has not been downloaded on this computer."""
    for path in (PROJECT_ROOT / "data" / "raw" / "manifest.json", ARTIFACTS / "data_snapshot.json"):
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    return None


def scoring_summary():
    return read_json("risk/scoring_summary.json")


def scoring_dates():
    """{name: {date, outcome_known, ...}} for the asset rankings that exist."""
    summary = scoring_summary() or {}
    dates = summary.get("dates", {})
    return {name: info for name, info in dates.items() if artifact_path(f"risk/{name}_assets.parquet").exists()}


def risk_table(date_name, kind):
    """kind: assets | asset_vulnerabilities | cves | cve_explanations"""
    if not date_name:
        return None
    return read_table(f"risk/{date_name}_{kind}.parquet")


def clear_cache():
    st.cache_data.clear()
