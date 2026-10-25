"""Load the project configuration (config/project_config.yaml) and build paths.

Every module imports `load_config()` and `project_path()` from here, so there is
only one place that knows where the project folder and the config file are.
"""

import hashlib
from pathlib import Path

import pandas as pd
import yaml

# The project root is two folders above this file: <root>/src/config.py
PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG_FILE = PROJECT_ROOT / "config" / "project_config.yaml"


def load_config(config_file=None):
    """Read the YAML configuration file and return it as a dictionary."""
    config_file = Path(config_file) if config_file else DEFAULT_CONFIG_FILE
    if not config_file.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_file}")
    with open(config_file, encoding="utf-8") as handle:
        config = yaml.safe_load(handle)
    if not isinstance(config, dict):
        raise ValueError(f"Configuration file is empty or invalid: {config_file}")
    return config


def config_fingerprint(config_file=None):
    """SHA-256 of the configuration file. Line endings are normalised first, so a copy
    checked out on Windows (CRLF) has the same fingerprint as the original."""
    config_file = Path(config_file) if config_file else DEFAULT_CONFIG_FILE
    return hashlib.sha256(config_file.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def project_path(config, key):
    """Return an absolute path for one of the folders listed under `paths:`."""
    try:
        relative = config["paths"][key]
    except KeyError as error:
        raise KeyError(f"'paths.{key}' is missing from the configuration") from error
    return PROJECT_ROOT / relative


def split_cutoffs(config, split_name):
    """Return the quarterly cutoff dates (as pandas Timestamps) for one split.

    Example: train {first: 2022-01-01, last: 2023-10-01} gives
    2022-01-01, 2022-04-01, ..., 2023-10-01 (8 cutoffs).
    """
    split = config["study"]["splits"][split_name]
    # "QS" = quarter start (1 Jan, 1 Apr, 1 Jul, 1 Oct).
    cutoffs = pd.date_range(split["first"], split["last"], freq="QS")
    if len(cutoffs) == 0:
        raise ValueError(f"Split '{split_name}' has no cutoff dates; check its first/last dates")
    return list(cutoffs)


def all_cutoffs(config):
    """Return {split_name: [cutoff dates]} for train, validation and test."""
    return {name: split_cutoffs(config, name) for name in ("train", "validation", "test")}
