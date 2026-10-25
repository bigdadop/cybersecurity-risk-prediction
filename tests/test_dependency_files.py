"""environment.yml (Conda) and requirements.txt (pip/Docker) must pin the same versions."""

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
NAME_MAP = {"xgboost-cpu": "xgboost"}  # pip's CPU-only XGBoost package is the same library


def conda_pins():
    spec = yaml.safe_load((ROOT / "environment.yml").read_text(encoding="utf-8"))
    pins = {}
    for item in spec["dependencies"]:
        if isinstance(item, str):
            name, version = item.split("=")[:2]
            pins[name] = version
    return pins


def pip_pins():
    pins = {}
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        match = re.match(r"^([A-Za-z0-9_.-]+)==([^;\s]+)", line)
        if match:
            pins[NAME_MAP.get(match.group(1).lower(), match.group(1).lower())] = match.group(2)
    return pins


def test_same_versions_in_conda_and_pip_files():
    conda = conda_pins()
    pip = pip_pins()
    assert conda.pop("python").startswith("3.12")
    assert conda == pip, {"only_or_different_in_conda": set(conda.items()) - set(pip.items()),
                          "only_or_different_in_pip": set(pip.items()) - set(conda.items())}


def test_run_manifest_records_the_installed_xgboost_version():
    from src.services.pipeline import package_versions

    assert package_versions()["xgboost"] == pip_pins()["xgboost"]  # pip installs it as xgboost-cpu
