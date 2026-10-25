"""The shared launcher's logic (src/services/launcher.py), tested without starting the
dashboard, so the same tests run on Windows, macOS and Linux."""

import os
import socket
import subprocess
import sys
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

import pytest

from src.config import config_fingerprint
from src.services import launcher
from src.services.pipeline import STAGES

PIPELINE = ["ingest", "validate", "dataset", "train", "report"]


def records(*stages, start_minute=0):
    return {stage: {"finished_utc": f"2026-10-25T10:{start_minute + i:02d}:00Z"} for i, stage in enumerate(stages)}


# --- which pipeline stage has to run -------------------------------------------------
def test_nothing_to_do_when_every_stage_is_up_to_date():
    assert launcher.first_stage_to_run(PIPELINE, {}, records(*PIPELINE), False, "", "none") == (None, [])


def test_missing_outputs_start_the_pipeline_at_that_stage():
    first, reasons = launcher.first_stage_to_run(PIPELINE, {"train": ["artifacts/models/x.joblib"]},
                                                 records(*PIPELINE), False, "", "none")
    assert first == "train" and "missing" in reasons[0]


def test_stage_older_than_the_stage_before_it_is_rerun():
    history = records(*PIPELINE)
    history["dataset"]["finished_utc"] = "2026-10-25T09:00:00Z"  # finished before 'validate'
    assert launcher.first_stage_to_run(PIPELINE, {}, history, False, "", "none")[0] == "dataset"


def test_stage_never_recorded_is_run():
    history = records(*PIPELINE)
    del history["train"]
    assert launcher.first_stage_to_run(PIPELINE, {}, history, False, "", "none")[0] == "train"


def test_changed_configuration_or_data_rebuilds_everything():
    assert launcher.first_stage_to_run(PIPELINE, {}, records(*PIPELINE), True, "", "none")[0] == "ingest"
    assert launcher.first_stage_to_run(PIPELINE, {}, records(*PIPELINE), False, "new snapshot", "none")[0] == "ingest"


def test_force_options():
    assert launcher.first_stage_to_run(PIPELINE, {}, records(*PIPELINE), False, "", "retrain")[0] == "train"
    assert launcher.first_stage_to_run(PIPELINE, {}, records(*PIPELINE), False, "", "pipeline")[0] == "ingest"
    # FORCE_RETRAIN never skips an earlier stage that is already needed
    missing = {"dataset": ["data/processed/train.parquet"]}
    assert launcher.first_stage_to_run(PIPELINE, missing, records(*PIPELINE), False, "", "retrain")[0] == "dataset"


def test_config_fingerprint_ignores_line_endings(tmp_path):
    unix, windows = tmp_path / "unix.yaml", tmp_path / "windows.yaml"
    unix.write_bytes(b"study:\n  horizon_days: 90\n")
    windows.write_bytes(b"study:\r\n  horizon_days: 90\r\n")  # as checked out by Git on Windows
    assert config_fingerprint(unix) == config_fingerprint(windows)
    windows.write_bytes(b"study:\r\n  horizon_days: 30\r\n")
    assert config_fingerprint(unix) != config_fingerprint(windows)


def test_stage_outputs_cover_every_pipeline_stage(config):
    outputs = launcher.stage_outputs(config)
    assert set(outputs) == set(STAGES) - {"download"}
    assert all(outputs[stage] for stage in outputs)


def test_results_bundle_lives_inside_the_project(config):
    bundle = launcher.results_bundle(config)
    names = {path.name for path in bundle}
    assert {"run_manifest.json", "data_snapshot.json", "selected_calibrated.joblib", "dataset_summary.json"} <= names
    assert all(launcher.ROOT in path.parents for path in bundle)


def test_plan_command_prints_a_usable_plan(capsys):
    assert launcher.plan_command("none") == 0
    plan = __import__("json").loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert set(plan) >= {"action", "reasons", "summary", "results_bundle"}
    assert plan["action"] in {"none", "download"} | set(STAGES)


# --- single instance and port 8080 ---------------------------------------------------
def test_port_in_use_detects_a_listening_program():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]
        assert launcher.port_in_use(port)
    assert not launcher.port_in_use(port)


def test_process_alive():
    assert launcher.process_alive(os.getpid())
    finished = subprocess.Popen([sys.executable, "-c", "pass"])
    finished.wait()
    assert not launcher.process_alive(finished.pid)
    assert not launcher.process_alive(0)


def test_lock_allows_one_launcher_at_a_time(tmp_path):
    lock = tmp_path / "launcher.lock"
    launcher.acquire_lock(lock)
    assert lock.read_text(encoding="utf-8") == str(os.getpid())
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        lock.write_text(str(other.pid), encoding="utf-8")  # a live launcher holds the lock
        with pytest.raises(launcher.LaunchError) as error:
            launcher.acquire_lock(lock)
        assert error.value.code == 3
    finally:
        other.kill()
        other.wait()
    launcher.acquire_lock(lock)  # its process is gone: the stale lock is replaced
    assert lock.read_text(encoding="utf-8") == str(os.getpid())
    launcher.release_lock(lock)
    assert not lock.exists()


# --- packages, environment and output ------------------------------------------------
def test_requirements_are_pinned_with_platform_markers():
    pins = {name: (version, marker) for name, version, marker in launcher.pinned_requirements()}
    assert {"pandas", "scikit-learn", "streamlit", "shap"} <= set(pins)
    assert "Darwin" in pins["xgboost"][1] and "Darwin" in pins["xgboost-cpu"][1]


def test_requirement_problems_reports_missing_and_wrong_versions(tmp_path):
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("pytest==0.0.1\nsurely-not-an-installed-package==1.0\n", encoding="utf-8")
    problems = launcher.requirement_problems(requirements)
    assert any("pytest" in p and "pins 0.0.1" in p for p in problems)
    assert any("surely-not-an-installed-package" in p and "not installed" in p for p in problems)


def test_child_environment_uses_utf8_and_reads_the_nvd_key_from_dotenv(tmp_path, monkeypatch):
    monkeypatch.setattr(launcher, "ROOT", tmp_path)
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    (tmp_path / ".env").write_text('NVD_API_KEY="example-key"\n', encoding="utf-8")
    environment = launcher.child_environment()
    assert environment["PYTHONUTF8"] == "1"
    assert environment["NVD_API_KEY"] == "example-key"


def test_http_ok_checks_status_and_content(tmp_path):
    (tmp_path / "index.html").write_text("<!doctype html><title>x</title>", encoding="utf-8")
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=str(tmp_path)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        assert launcher.http_ok("/", "<!doctype html", port=port)
        assert not launcher.http_ok("/", "something else", port=port)
        assert not launcher.http_ok("/missing.html", "x", port=port)
    finally:
        server.shutdown()
        server.server_close()


def test_banner_matches_the_documented_format():
    assert launcher.banner("127.0.0.1").splitlines() == [
        "====================================================",
        " CYBERSECURITY RISK PREDICTION",
        "====================================================",
        " Application status : RUNNING",
        " Dashboard          : http://localhost:8080",
        " Host binding       : 127.0.0.1:8080",
        "====================================================",
    ]


def test_option_example_uses_this_systems_syntax():
    example = launcher.option_example("FORCE_RETRAIN=1")
    expected = '$env:FORCE_RETRAIN = "1"; .\\run.ps1' if os.name == "nt" else "FORCE_RETRAIN=1 bash run.sh"
    assert example == expected
