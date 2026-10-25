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

import copyreg
import json
import math
from contextlib import contextmanager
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


def restore_booster(model_bytes):
    """Rebuild an XGBoost booster that was saved in XGBoost's portable model format."""
    import xgboost

    booster = xgboost.Booster()
    booster.load_model(bytearray(model_bytes))
    return booster


def _reduce_booster(booster):
    return restore_booster, (bytes(booster.save_raw("ubj")),)


@contextmanager
def portable_xgboost_pickling():
    """While active, XGBoost boosters are pickled in XGBoost's portable model format.

    XGBoost's own pickle format also stores the training state, including the text form
    of the C++ random-number generator. That text differs between C++ libraries, so a
    model pickled on Linux cannot be loaded on Windows ("input stream corrupted"). The
    model format holds everything needed for predictions and is the same everywhere."""
    try:
        import xgboost
    except ImportError:
        yield
        return
    previous = copyreg.dispatch_table.get(xgboost.Booster)
    copyreg.pickle(xgboost.Booster, _reduce_booster)
    try:
        yield
    finally:
        if previous is None:
            copyreg.dispatch_table.pop(xgboost.Booster, None)
        else:
            copyreg.dispatch_table[xgboost.Booster] = previous


def save_model(model, config, name, metadata=None):
    folder = artifact_dir(config, "models")
    with portable_xgboost_pickling():
        joblib.dump(model, folder / f"{name}.joblib")
    if metadata is not None:
        save_json(metadata, folder / f"{name}.json")
    return folder / f"{name}.joblib"


def load_model(config, name):
    path = artifact_dir(config, "models") / f"{name}.joblib"
    if not path.exists():
        raise FileNotFoundError(f"Model '{name}' not found at {path}. Run: python -m src.models.train_classifier")
    return joblib.load(path)
