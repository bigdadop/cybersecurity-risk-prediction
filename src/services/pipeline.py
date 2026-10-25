"""Run the whole workflow, or part of it, with one command.

    python -m src.services.pipeline                  # every stage, in order
    python -m src.services.pipeline --from train     # start at a later stage
    python -m src.services.pipeline --only evaluate  # a single stage
    python -m src.services.pipeline --skip-download  # use the cached data/raw files

Stages (each one reads the previous stage's saved outputs):
  download    public data -> data/raw (cached)
  ingest      raw files -> tidy tables in data/interim
  validate    schema checks, data-quality report, leakage audit
  dataset     features + labels per cutoff -> data/processed
  inventory   synthetic asset inventory -> data/synthetic
  train       likelihood classifiers (train split; selection on validation)
  regress     impact regression
  evaluate    one-time evaluation on the test split
  leakage     naive-pipeline experiment (how much leaky features would change results)
  explain     SHAP explanations
  predict     CVE and asset scores on the scoring dates
  dictionary  data dictionary
  figures     report figures from the saved results
  report      reports/experiment_results.md from the saved results

artifacts/run_manifest.json records what ran, how long it took and the package versions.
"""

import argparse
import json
import platform
import time
from importlib import metadata

from src.config import config_fingerprint, load_config
from src.services.artifacts import artifact_dir, load_json, save_json
from src.utils.logging_config import get_logger, setup_logging

log = get_logger(__name__)
PACKAGES = ["pandas", "numpy", "scikit-learn", "xgboost", "shap", "streamlit", "plotly", "matplotlib", "pyarrow"]
# Outside macOS, XGBoost is installed as its CPU-only build "xgboost-cpu" (see requirements.txt).
DISTRIBUTIONS = {"xgboost": ["xgboost", "xgboost-cpu"]}


def stage_functions():
    # Imported here so that `--help` works even before the environment is complete.
    from src.data.data_dictionary import run_data_dictionary
    from src.data.dataset import run_build_datasets
    from src.data.download import run_download
    from src.data.ingest import run_ingest
    from src.data.synthetic_inventory import run_synthetic_inventory
    from src.data.validate import run_validation
    from src.explainability.shap_explainer import run_explainability
    from src.models.evaluate import run_evaluation
    from src.models.leakage_experiment import run_leakage_experiment
    from src.models.predict import run_predictions
    from src.models.train_classifier import run_training
    from src.models.train_regressor import run_regression
    from src.services.figures import run_figures
    from src.services.report import run_report

    return {
        "download": run_download, "ingest": run_ingest, "validate": run_validation, "dataset": run_build_datasets,
        "inventory": run_synthetic_inventory, "train": run_training, "regress": run_regression,
        "evaluate": run_evaluation, "leakage": run_leakage_experiment, "explain": run_explainability,
        "predict": run_predictions, "dictionary": run_data_dictionary, "figures": run_figures, "report": run_report,
    }


STAGES = ["download", "ingest", "validate", "dataset", "inventory", "train", "regress", "evaluate", "leakage",
          "explain", "predict", "dictionary", "figures", "report"]


def package_versions():
    versions = {"python": platform.python_version()}
    for name in PACKAGES:
        versions[name] = None
        for distribution in DISTRIBUTIONS.get(name, [name]):
            try:
                versions[name] = metadata.version(distribution)
                break
            except metadata.PackageNotFoundError:
                continue
    return versions


def run_pipeline(stages, config):
    functions = stage_functions()
    manifest_path = artifact_dir(config) / "run_manifest.json"
    manifest = load_json(manifest_path, {"stages": {}})
    manifest["config_sha256"] = config_fingerprint()
    manifest["packages"] = package_versions()
    for stage in stages:
        log.info("===== Stage: %s =====", stage)
        started = time.time()
        functions[stage](config)
        seconds = round(time.time() - started, 1)
        manifest["stages"][stage] = {"finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seconds": seconds}
        save_json(manifest, manifest_path)
        log.info("Stage %s finished in %.0f s", stage, seconds)
    raw_manifest = load_json(artifact_dir(config).parent / config["paths"]["raw"] / "manifest.json", {})
    manifest["data_snapshot_date"] = raw_manifest.get("snapshot_date")
    manifest["kev_catalog_version"] = raw_manifest.get("sources", {}).get("kev", {}).get("catalog_version")
    save_json(manifest, manifest_path)
    return manifest


def main():
    parser = argparse.ArgumentParser(description="Run the cybersecurity risk prediction pipeline.")
    parser.add_argument("--from", dest="start", choices=STAGES, help="start at this stage")
    parser.add_argument("--only", choices=STAGES, help="run only this stage")
    parser.add_argument("--skip-download", action="store_true", help="use the cached files in data/raw")
    args = parser.parse_args()
    setup_logging()
    if args.only:
        stages = [args.only]
    else:
        stages = STAGES[STAGES.index(args.start):] if args.start else list(STAGES)
        if args.skip_download and "download" in stages:
            stages.remove("download")
    manifest = run_pipeline(stages, load_config())
    log.info("Pipeline finished: %s", json.dumps({k: v["seconds"] for k, v in manifest["stages"].items()}))


if __name__ == "__main__":
    main()
