"""Where pipeline outputs ("artifacts") are stored, and small save/load helpers.

artifacts/
  data_quality.json            data coverage report (validate stage)
  models/                      fitted pipelines (.joblib) + training metadata (.json)
  evaluation/                  test metrics (.csv/.json) and curve data
  figures/                     PNG plots used by the reports
  explainability/              SHAP values and per-prediction explanations
  risk/                        asset rankings and CVE predictions for the dashboard
  run_manifest.json            what was run, when, with which package versions
"""

import json
import math
from pathlib import Path

import joblib

from src.config import project_path

SUBFOLDERS = ("models", "evaluation", "figures", "explainability", "risk")


def artifact_dir(config, subfolder=None):
    base = project_path(config, "artifacts")
    folder = base / subfolder if subfolder else base
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def _clean(value):
    """Make numpy numbers and NaN JSON-friendly (NaN/inf become null)."""
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    if hasattr(value, "item") and not isinstance(value, (str, bytes)):
        try:
            value = value.item()
        except (ValueError, AttributeError):
            pass
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return None
    return value


def save_json(data, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(_clean(data), indent=2), encoding="utf-8")
    return path


def load_json(path, default=None):
    path = Path(path)
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def save_model(model, config, name, metadata=None):
    folder = artifact_dir(config, "models")
    joblib.dump(model, folder / f"{name}.joblib")
    if metadata is not None:
        save_json(metadata, folder / f"{name}.json")
    return folder / f"{name}.joblib"


def load_model(config, name):
    path = artifact_dir(config, "models") / f"{name}.joblib"
    if not path.exists():
        raise FileNotFoundError(f"Model '{name}' not found at {path}. Run: python -m src.models.train_classifier")
    return joblib.load(path)
