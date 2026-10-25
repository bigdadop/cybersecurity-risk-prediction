"""One-command start, shared by run.sh (macOS/Linux), run.command (macOS) and run.ps1 (Windows).

The platform launchers only find a suitable Python and create the project's virtual
environment (.venv). Everything else happens here, the same way on every system:

  1. System checks   project files present, no second copy running, port 8080 free
  2. Python          the interpreter of .venv (Python 3.12 or 3.13; 3.12 recommended)
  3. Packages        installs requirements.txt into .venv when it is missing or changed
  4. Data            downloads missing public data - or, when no local data exists at all,
                     uses the results of the documented run that come with the repository
  5. Pipeline        runs the stages of src/services/pipeline.py whose outputs are missing
                     or out of date
  6. Checks          loads the saved models and results and renders every dashboard page
  7. Dashboard       starts the Streamlit app on port 8080; RUNNING is printed only after
                     its health check passes. Ctrl+C stops it.

Environment variables (all optional):
  FORCE_RETRAIN=1    re-train the models and redo every later stage
  FORCE_PIPELINE=1   rebuild everything from the public data (downloaded if missing)
  HOST=0.0.0.0       also accept connections from other computers (default 127.0.0.1)
  NVD_API_KEY=...    faster NVD downloads (can also be set in .env)

The sub-commands "plan" and "check" are used by the launcher itself, in fresh processes
once the packages are installed. Only the standard library is imported at the top of
this file, because it runs before the project's packages are installed.

Usage (normally through run.sh / run.ps1):   python -m src.services.launcher
"""

import argparse
import hashlib
import importlib
import importlib.metadata
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PORT = 8080
APP_ENTRY = "app/streamlit_app.py"
RUN_DIR = ROOT / ".run"
LOCK_FILE = RUN_DIR / "launcher.lock"
VENV_DIR = ROOT / ".venv"
STAMP_FILE = VENV_DIR / ".requirements-installed"
HEALTH_TIMEOUT_SECONDS = 120
TOTAL_STEPS = 7
WINDOWS = os.name == "nt"
MACOS = sys.platform == "darwin"
DASHBOARD_PAGES = ["overview", "asset_explorer", "explainability", "model_performance", "data_methodology"]
EXIT_INTERRUPTED, EXIT_TERMINATED = 130, 143

current_step = "start-up"
stop_signal = "INT"


# -----------------------------------------------------------------------------
# Messages and errors
# -----------------------------------------------------------------------------
class LaunchError(Exception):
    """A start-up step failed. Carries the exit code and the lines to show."""

    def __init__(self, code, *lines):
        super().__init__(lines[0] if lines else "start-up failed")
        self.code = code
        self.lines = lines


def fail(code, *lines):
    raise LaunchError(code, *lines)


def say(text=""):
    print(text, flush=True)


def step(number, title):
    global current_step
    current_step = title
    say(f"\n[{number}/{TOTAL_STEPS}] {title}")


def ok(text):
    say(f"      OK {text}")


def info(text):
    say(f"      {text}")


def note(text):
    say(f"      NOTE {text}")


def relative(path):
    try:
        return Path(path).relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


def option_example(assignment):
    """How to set an option variable on this system, e.g. FORCE_RETRAIN=1."""
    name, value = assignment.split("=", 1)
    if WINDOWS:
        return f'$env:{name} = "{value}"; .\\run.ps1'
    return f"{assignment} bash run.sh"


def hint_for_step(title):
    if title.startswith("Python packages"):
        lines = ["Check the internet connection (or proxy settings) and start the launcher again;",
                 "pip keeps downloaded files in its cache. Full log: .run/pip-install.log"]
        if MACOS:
            lines.append("On macOS, XGBoost also needs the OpenMP runtime: brew install libomp")
        if WINDOWS:
            lines.append("On Windows, 'DLL load failed' usually means the Microsoft Visual C++ Redistributable")
            lines.append("(x64) is missing: https://aka.ms/vs/17/release/vc_redist.x64.exe")
        return lines
    if title.startswith("Public data"):
        return ["The download needs internet access to nvd.nist.gov, services.nvd.nist.gov, www.cisa.gov,",
                "epss.empiricalsecurity.com and gitlab.com. Files already downloaded are kept, so starting",
                "the launcher again resumes the download. A free NVD API key (NVD_API_KEY in .env) avoids",
                "most rate-limit waits."]
    if title.startswith("Pipeline"):
        return ["The failing pipeline stage is named in the log above. After fixing the cause, start the",
                "launcher again (finished stages are reused), or rebuild every stage with:",
                f"    {option_example('FORCE_PIPELINE=1')}",
                "The pipeline needs about 4.5 GB of free memory."]
    if title.startswith("Checking"):
        return ["The saved models or results could not be used. Re-create them with:",
                f"    {option_example('FORCE_RETRAIN=1')}"]
    if title.startswith("Dashboard"):
        return [f"See the Streamlit messages above. Check that nothing else uses port {PORT}."]
    return []


def print_failure(error):
    sys.stderr.write(f"\nFAILED during: {current_step}\n")
    for line in error.lines:
        sys.stderr.write(f"  {line}\n")
    for line in hint_for_step(current_step):
        sys.stderr.write(f"  {line}\n")
    sys.stderr.flush()


def is_true(value):
    return str(value or "").strip().lower() in ("1", "true", "yes")


# -----------------------------------------------------------------------------
# Step 1: single instance and port 8080
# -----------------------------------------------------------------------------
def process_alive(pid):
    """True if a process with this PID exists. Never sends a signal (on Windows,
    os.kill would terminate the process, so the Win32 API is asked instead)."""
    if pid <= 0:
        return False
    if WINDOWS:
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        kernel32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        kernel32.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5  # access denied: it exists, we may not query it
        try:
            exit_code = ctypes.c_uint32()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return True
            return exit_code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def acquire_lock(lock_file=LOCK_FILE):
    """Make sure only one launcher works on this project at a time."""
    lock_file.parent.mkdir(parents=True, exist_ok=True)
    for _ in range(2):
        try:
            descriptor = os.open(lock_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                other = int(lock_file.read_text(encoding="utf-8").strip() or 0)
            except (OSError, ValueError):
                other = 0
            if other and other != os.getpid() and process_alive(other):
                fail(3, f"The launcher is already running for this project (process {other}).",
                     f"Use that copy (http://localhost:{PORT} once it reports RUNNING), or stop it first",
                     "with Ctrl+C in its window.",
                     f"If no launcher is running any more, delete {relative(lock_file)} and start again.")
            lock_file.unlink(missing_ok=True)  # left over from a launcher that was killed
            continue
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(str(os.getpid()))
        return lock_file
    fail(3, f"Could not create the lock file {relative(lock_file)}.")


def release_lock(lock_file=LOCK_FILE):
    try:
        if lock_file.read_text(encoding="utf-8").strip() == str(os.getpid()):
            lock_file.unlink()
    except OSError:
        pass  # nothing to release


def port_in_use(port=PORT, host="127.0.0.1"):
    """True if another program already uses the port (connection test, then bind test)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(1.0)
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            return True
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        if not WINDOWS:  # on Windows this option would allow taking over a busy port
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind((host, port))
        except OSError:
            return True
    return False


def run_quiet(command):
    try:
        return subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def port_owners(port=PORT):
    """[(pid, description)] of programs listening on the port, as far as the system says."""
    owners = []
    if WINDOWS:
        for line in run_quiet(["netstat", "-ano", "-p", "TCP"]).splitlines():
            parts = line.split()
            # A listening socket has the foreign address *:0 (the state column is translated).
            if len(parts) >= 5 and parts[1].endswith(f":{port}") and parts[2].endswith(":0"):
                pid = parts[-1]
                listing = run_quiet(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"]).strip()
                name = listing.split(",")[0].strip('"') if listing.startswith('"') else "unknown program"
                owners.append((pid, f"{name} (PID {pid}) listening on {parts[1]}"))
    elif shutil.which("lsof"):
        for line in run_quiet(["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"]).splitlines()[1:]:
            parts = line.split()
            if len(parts) > 8:
                owners.append((parts[1], f"{parts[0]} (PID {parts[1]}) listening on {parts[8]}"))
    elif shutil.which("ss"):
        for line in run_quiet(["ss", "-ltnp", f"sport = :{port}"]).splitlines()[1:]:
            match = re.search(r"pid=(\d+)", line)
            owners.append((match.group(1) if match else "", " ".join(line.split())))
    unique = {}
    for pid, description in owners:
        unique.setdefault(pid or description, (pid, description))
    return list(unique.values())


def is_this_dashboard(pid):
    """True if the PID is this project's Streamlit dashboard (macOS/Linux only)."""
    if WINDOWS or not str(pid).isdigit():
        return False
    arguments = run_quiet(["ps", "-p", str(pid), "-o", "args="])
    if "streamlit" not in arguments or "streamlit_app.py" not in arguments:
        return False
    cwd = ""
    proc_cwd = Path(f"/proc/{pid}/cwd")
    if proc_cwd.exists():
        try:
            cwd = os.readlink(proc_cwd)
        except OSError:
            cwd = ""
    elif shutil.which("lsof"):
        listing = run_quiet(["lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"])
        cwd = next((line[1:] for line in listing.splitlines() if line.startswith("n")), "")
    return bool(cwd) and Path(cwd).resolve() == ROOT


def fail_port_in_use():
    lines = [f"Port {PORT} is already in use. The launcher does not switch to another port and does",
             "not stop other programs."]
    owners = port_owners()
    if owners:
        lines.append("Program using the port:")
        lines.extend(f"    {description}" for _, description in owners)
    else:
        command = f"netstat -ano | findstr :{PORT}" if WINDOWS else f"lsof -nP -iTCP:{PORT} -sTCP:LISTEN"
        lines.append(f"(The program could not be identified; try: {command})")
    ours = [pid for pid, _ in owners if is_this_dashboard(pid)]
    if ours:
        lines.append(f"This project's dashboard is already running (process {ours[0]}): open http://localhost:{PORT}.")
        lines.append(f"To restart it, stop that copy first (Ctrl+C in its window, or: kill {ours[0]}).")
    else:
        lines.append("Stop that program (or move it to another port) and start the launcher again.")
    fail(6, *lines)


# -----------------------------------------------------------------------------
# Steps 2-3: Python and packages
# -----------------------------------------------------------------------------
def check_python():
    version = platform.python_version()
    if not (3, 12) <= sys.version_info[:2] <= (3, 13):
        fail(4, f"The launcher runs on Python {version}, but this project needs Python 3.12 or 3.13",
             "(the pinned packages, e.g. numpy 2.5, have no wheels for other versions).",
             "Delete the .venv folder and start run.sh / run.ps1 again with a supported Python.")
    if not VENV_DIR.exists() or not Path(sys.prefix).resolve() == VENV_DIR.resolve():
        fail(4, f"The launcher must run inside the project's virtual environment ({relative(VENV_DIR)}),",
             f"but it runs from {sys.prefix}.",
             "Start the project with run.sh (macOS/Linux) or run.ps1 (Windows); they create .venv.")
    ok(f"Python {version} from the project's virtual environment (.venv)")


def pinned_requirements(path=None):
    """[(name, version, marker)] for every 'name==version' line of requirements.txt."""
    path = Path(path) if path else ROOT / "requirements.txt"
    pins = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        match = re.match(r"^([A-Za-z0-9_.-]+)==([^;\s]+)\s*(?:;\s*(.+))?$", line)
        if match:
            pins.append(match.groups())
    return pins


def requirement_problems(path=None):
    """Pinned packages that are missing or installed with another version."""
    try:
        from packaging.markers import Marker
    except ImportError:
        return ["the 'packaging' module is not installed yet"]
    problems = []
    for name, version, marker in pinned_requirements(path):
        if marker and not Marker(marker).evaluate():
            continue
        try:
            installed = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            problems.append(f"{name}=={version} is not installed")
            continue
        if installed != version:
            problems.append(f"{name} {installed} is installed, requirements.txt pins {version}")
    return problems


def requirements_fingerprint():
    data = (ROOT / "requirements.txt").read_bytes()
    return hashlib.sha256(data + f"{platform.python_version()}|{sys.platform}".encode()).hexdigest()


def run_and_log(command, log_path):
    """Run a command, showing its output and saving it to a log file. Returns the exit code."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "w", encoding="utf-8") as log:
        process = subprocess.Popen(command, cwd=ROOT, env=child_environment(), stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        for line in process.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            log.write(line)
        return process.wait()


def ensure_requirements():
    fingerprint = requirements_fingerprint()
    stamp = STAMP_FILE.read_text(encoding="utf-8").strip() if STAMP_FILE.exists() else ""
    if stamp == fingerprint and not requirement_problems():
        ok("All packages pinned in requirements.txt are installed (no pip install needed)")
    else:
        info("Installing requirements.txt into .venv (first run: several minutes, about 400 MB of downloads) ...")
        code = run_and_log([sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "--no-input",
                            "-r", str(ROOT / "requirements.txt")], RUN_DIR / "pip-install.log")
        if code != 0:
            fail(5, f"pip could not install requirements.txt (exit code {code}).")
        importlib.invalidate_caches()
        problems = requirement_problems()
        if problems:
            fail(5, "The installed package versions do not match requirements.txt:", *problems)
        if subprocess.run([sys.executable, "-m", "pip", "check"], cwd=ROOT, env=child_environment()).returncode != 0:
            fail(5, "pip reports conflicting package dependencies (listed above).")
        STAMP_FILE.write_text(fingerprint, encoding="utf-8")
        ok("Installed and verified every package pinned in requirements.txt")
    # Native libraries are only found when the package is imported, so import the critical ones.
    probe = subprocess.run([sys.executable, "-c", "import xgboost, sklearn, shap, streamlit, pyarrow"],
                           cwd=ROOT, env=child_environment(), capture_output=True, text=True, errors="replace")
    if probe.returncode != 0:
        detail = (probe.stderr.strip().splitlines() or ["(no details)"])[-1]
        fail(5, "A required package is installed but cannot be loaded:", detail)
    ok("Native libraries load (XGBoost, scikit-learn, SHAP, Streamlit, PyArrow)")


def child_environment():
    """Environment for every child process: UTF-8 everywhere, unbuffered output, and
    NVD_API_KEY from .env when it is not already set (the value is never printed)."""
    environment = dict(os.environ)
    environment["PYTHONUTF8"] = "1"
    environment["PYTHONUNBUFFERED"] = "1"
    env_file = ROOT / ".env"
    if not environment.get("NVD_API_KEY") and env_file.exists():
        for line in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
            match = re.match(r"^\s*NVD_API_KEY\s*=\s*(.*)$", line)
            if match and match.group(1).strip().strip("\"'"):
                environment["NVD_API_KEY"] = match.group(1).strip().strip("\"'")
    return environment


def run_child(command, failure_code, failure_message):
    # stderr is merged into stdout: Windows PowerShell may treat stderr lines as errors
    result = subprocess.run(command, cwd=ROOT, env=child_environment(), stderr=subprocess.STDOUT)
    if result.returncode != 0:
        fail(failure_code, f"{failure_message} (exit code {result.returncode}).")


# -----------------------------------------------------------------------------
# Steps 4-5: which data and pipeline stages are needed ("plan" sub-command)
# -----------------------------------------------------------------------------
def first_stage_to_run(stages, missing, records, config_changed, snapshot_message, force):
    """Where must the pipeline start? Returns (stage or None, [reasons]).

    missing: {stage: [missing output paths]}, records: {stage: {"finished_utc": ...}}.
    A stage must run when its outputs are missing, when the pipeline never recorded it,
    or when it finished before the stage it depends on (its inputs are newer)."""
    first, reasons = None, []
    if config_changed:
        first = stages[0]
        reasons.append("config/project_config.yaml changed since the last pipeline run")
    elif snapshot_message:
        first = stages[0]
        reasons.append(snapshot_message)
    else:
        previous = ""
        for stage in stages:
            record = records.get(stage)
            if missing.get(stage):
                first = stage
                reasons.append(f"stage '{stage}': {len(missing[stage])} output file(s) missing, "
                               f"e.g. {missing[stage][0]}")
            elif record is None:
                first = stage
                reasons.append(f"stage '{stage}' has never been run by the pipeline")
            elif record["finished_utc"] < previous:
                first = stage
                reasons.append(f"stage '{stage}' is older than the stage before it")
            if first:
                break
            previous = record["finished_utc"]
    if force == "pipeline":
        first = stages[0]
        reasons.append("FORCE_PIPELINE=1: re-running every stage")
    elif force == "retrain" and (first is None or stages.index(first) > stages.index("train")):
        first = "train"
        reasons.append("FORCE_RETRAIN=1: re-training the models and every later stage")
    return first, reasons


def stage_outputs(config):
    """The files each pipeline stage must leave behind."""
    from src.config import PROJECT_ROOT, all_cutoffs, project_path

    interim, processed, synthetic, artifacts = (project_path(config, k) for k in
                                                ("interim", "processed", "synthetic", "artifacts"))
    splits = all_cutoffs(config)
    scoring = list(config["risk_scoring"]["scoring_dates"])
    models = artifacts / "models"
    evaluation = artifacts / "evaluation"
    return {
        "ingest": [interim / f"{n}.parquet" for n in ("cves", "cve_products", "nvd_analysis", "kev", "exploitdb",
                                                      "cna_names")],
        "validate": [artifacts / "data_quality.json", artifacts / "leakage_audit.json", artifacts / "data_snapshot.json"],
        "dataset": [processed / "train.parquet", processed / "dataset_summary.json"]
                   + [processed / s / f"cutoff={c:%Y-%m-%d}.parquet" for s in ("validation", "test") for c in splits[s]]
                   + [processed / "scoring" / f"{name}.parquet" for name in scoring],
        "inventory": [synthetic / n for n in ("assets.csv", "asset_software.csv", "asset_vulnerabilities.parquet")],
        "train": [models / f"{n}.joblib" for n in ("logistic_regression", "random_forest", "xgboost",
                                                    "selected_calibrated", "refit_train_validation",
                                                    "sensitivity_without_kev_buildout")]
                 + [models / f"ablation_{n}.joblib" for n in config["models"]["ablations"]]
                 + [models / "training_summary.json"],
        "regress": [models / "impact_regressor.joblib", evaluation / "regression_metrics.json"],
        "evaluate": [evaluation / n for n in ("evaluation_summary.json", "metrics_summary.csv", "metrics_per_cutoff.csv",
                                             "curves.json", "calibration.json", "confusion.json",
                                             "ranking_agreement.csv", "positive_ranks.csv",
                                             "test_top_predictions.parquet", "asset_semisynthetic_check.json")],
        "leakage": [evaluation / "leakage_experiment.json"],
        "explain": [artifacts / "explainability" / n for n in ("global_importance.csv", "global_importance_by_feature.csv",
                                                              "stability.json", "shap_sample.parquet",
                                                              "explainer_info.json")]
                   + [artifacts / "figures" / "shap_summary.png"],
        "predict": [artifacts / "risk" / "scoring_summary.json"]
                   + [artifacts / "risk" / f"{name}_{kind}.parquet" for name in scoring
                      for kind in ("assets", "asset_vulnerabilities", "cves", "cve_explanations")],
        "dictionary": [artifacts / "data_dictionary.csv"],
        "figures": [artifacts / "figures" / f"{n}.png" for n in ("pr_curves", "roc_curves", "precision_at_k",
                                                                 "pr_auc_by_cutoff", "calibration", "regression_impact",
                                                                 "feature_importance", "positives_per_cutoff")],
        "report": [PROJECT_ROOT / "reports" / "experiment_results.md"],
    }


def results_bundle(config):
    """The saved results the dashboard and the checks need (they are committed to the
    repository), as opposed to the large intermediate data files."""
    from src.config import project_path

    outputs = stage_outputs(config)
    files = [path for stage in ("validate", "train", "regress", "evaluate", "leakage", "explain", "predict",
                                "dictionary", "figures") for path in outputs[stage]]
    files += [project_path(config, "processed") / "dataset_summary.json",
              project_path(config, "artifacts") / "run_manifest.json"]
    return files


def missing_raw_files(config):
    """Public data files that are recorded as needed but not present in data/raw."""
    import datetime as dt

    from src.config import project_path
    from src.data.download import epss_dates_needed, history_windows

    raw = project_path(config, "raw")
    manifest_path = raw / "manifest.json"
    if not manifest_path.exists():
        return ["no public data has been downloaded yet (data/raw/manifest.json is missing)"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    sources = manifest.get("sources", {})
    snapshot = dt.date.fromisoformat(manifest["snapshot_date"])
    missing = []

    def present(entry, folder=""):
        return bool(entry) and (raw / folder / entry["file"]).exists()

    for year in range(config["download"]["nvd_first_year"], snapshot.year + 1):
        if not present(sources.get("nvd_feeds", {}).get(str(year))):
            missing.append(f"NVD CVE feed {year}")
    for name in ("kev", "exploitdb", "nvd_sources"):
        if not present(sources.get(name)):
            missing.append(f"{name} file")
    windows = sources.get("nvd_history", {}).get("windows", {})
    start = dt.date.fromisoformat(config["download"]["nvd_history_start"])
    for begin, end in history_windows(start, snapshot, config["download"]["nvd_history_window_days"]):
        entry = windows.get(begin.isoformat())
        path = raw / "nvd_history" / f"initial_analysis_{begin:%Y%m%d}.json.gz"
        if not entry or entry["end"] < end.isoformat() or not path.exists():
            missing.append(f"NVD history window starting {begin}")
    epss_files = sources.get("epss", {}).get("files", {})
    for day in epss_dates_needed(config, snapshot):
        if not present(epss_files.get(day.isoformat()), "epss"):
            missing.append(f"EPSS file for {day}")
    return missing


def plan_command(force):
    """Print a JSON plan: what data and which pipeline stages are needed."""
    from src.config import config_fingerprint, load_config, project_path
    from src.services.pipeline import STAGES

    config = load_config()
    stages = [s for s in STAGES if s != "download"]
    bundle = results_bundle(config)
    bundle_missing = [relative(p) for p in bundle if not p.exists()]
    run_path = project_path(config, "artifacts") / "run_manifest.json"
    run = json.loads(run_path.read_text(encoding="utf-8")) if run_path.exists() else {}
    plan = {"action": "none", "reasons": [], "summary": "",
            "results_bundle": {"complete": not bundle_missing, "missing": bundle_missing[:5],
                               "snapshot": run.get("data_snapshot_date")}}

    raw_missing = missing_raw_files(config)
    if raw_missing:
        shown = ", ".join(raw_missing[:5]) + (f" and {len(raw_missing) - 5} more" if len(raw_missing) > 5 else "")
        plan.update(action="download", reasons=[f"missing public data: {shown}"])
        print(json.dumps(plan))
        return 0

    raw_manifest = json.loads((project_path(config, "raw") / "manifest.json").read_text(encoding="utf-8"))
    snapshot = raw_manifest["snapshot_date"]
    current_config = config_fingerprint()
    config_changed = bool(run.get("config_sha256")) and run["config_sha256"] != current_config
    snapshot_message = ""
    if run.get("data_snapshot_date") and run["data_snapshot_date"] != snapshot:
        snapshot_message = (f"the downloaded data (snapshot {snapshot}) differs from the data behind the results "
                            f"({run['data_snapshot_date']})")
    outputs = stage_outputs(config)
    missing = {stage: [relative(p) for p in outputs[stage] if not p.exists()] for stage in stages}
    first, reasons = first_stage_to_run(stages, missing, run.get("stages", {}), config_changed, snapshot_message, force)
    plan.update(action=first or "none", reasons=reasons)
    if first is None:
        last = max((r["finished_utc"] for r in run.get("stages", {}).values()), default="?")
        plan["summary"] = (f"all {len(stages)} stages are up to date (data snapshot {snapshot}, "
                           f"last stage finished {last})")
    print(json.dumps(plan))
    return 0


def run_plan(force):
    result = subprocess.run([sys.executable, "-m", "src.services.launcher", "plan", "--force", force], cwd=ROOT,
                            env=child_environment(), capture_output=True, text=True, encoding="utf-8",
                            errors="replace")
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        fail(7, "Could not work out which pipeline stages are needed (details above).")
    return json.loads(result.stdout.strip().splitlines()[-1])


# -----------------------------------------------------------------------------
# Step 6: can the saved models and results be used? ("check" sub-command)
# -----------------------------------------------------------------------------
def check_feature_frame(config):
    """A small, plausible feature table used to exercise the models when the local data
    needed for real CVE rows has not been downloaded."""
    import numpy as np
    import pandas as pd

    from src.data.feature_engineering import feature_lists

    groups = feature_lists(config)
    rows = 5
    frame = pd.DataFrame({column: [np.nan] * rows for column in groups["numeric"]})
    frame["epss_score"] = [0.0005, 0.01, 0.2, 0.6, 0.97]
    frame["epss_percentile"] = [0.1, 0.5, 0.9, 0.97, 0.999]
    frame["cvss3_base"] = [5.0, 7.5, 9.8, np.nan, 8.8]
    for column in groups["count"]:
        frame[column] = [0.0, 1.0, 5.0, 20.0, 100.0]
    for column in groups["binary"]:
        frame[column] = [0, 1, 0, 1, 0]
    for column in groups["categorical"]:
        frame[column] = ["unknown"] * rows
    return frame


def check_command(mode):
    import numpy as np
    import pandas as pd

    from src.config import load_config, project_path
    from src.models.train_classifier import predict_probability
    from src.models.train_regressor import IMPACT_MAX, predict_impact
    from src.services.artifacts import artifact_dir, load_json, load_model

    config = load_config()
    training = load_json(artifact_dir(config, "models") / "training_summary.json")
    model = load_model(config, "selected_calibrated")
    impact_model = load_model(config, "impact_regressor")
    scoring = list(config["risk_scoring"]["scoring_dates"])

    if mode == "full":
        frame = pd.read_parquet(project_path(config, "processed") / "scoring" / f"{scoring[0]}.parquet")
        sample = frame[frame["known_exploited"] == 0].head(1000)
        texts = pd.read_parquet(project_path(config, "interim") / "cves.parquet",
                                columns=["cve_id", "description", "source_identifier"]).head(200)
        source = "real CVEs"
    else:
        sample = check_feature_frame(config)
        texts = pd.DataFrame({"description": ["A remote attacker can execute arbitrary code via a crafted request.",
                                              "Cross-site scripting in the admin page.",
                                              "Information disclosure through verbose error messages."],
                              "source_identifier": ["unknown"] * 3})
        source = "a small test sample (real CVE rows need the local data)"
    probabilities = predict_probability(model, sample, config)
    if len(probabilities) != len(sample) or not np.isfinite(probabilities).all() \
            or ((probabilities < 0) | (probabilities > 1)).any():
        sys.exit("the selected model returned invalid probabilities")
    impacts = predict_impact(impact_model, texts)
    if not np.isfinite(impacts).all() or ((impacts < 0) | (impacts > IMPACT_MAX)).any():
        sys.exit("the impact regressor returned invalid estimates")

    evaluation = load_json(artifact_dir(config, "evaluation") / "evaluation_summary.json")
    selected = {m["method"]: m for m in evaluation["metrics"]}["selected_calibrated"]
    risk = load_json(artifact_dir(config, "risk") / "scoring_summary.json")
    for name in scoring:
        assets = pd.read_parquet(artifact_dir(config, "risk") / f"{name}_assets.parquet")
        if assets.empty or not assets["risk_score"].between(0, 100).all():
            sys.exit(f"the asset ranking for '{name}' is empty or has scores outside 0-100")
    explainer = load_json(artifact_dir(config, "explainability") / "explainer_info.json")

    ok(f"selected model ({training['selected_model']}, calibrated) loaded; scored {len(sample)} rows of "
       f"{source}, probabilities valid")
    ok(f"impact regressor loaded; {len(texts)} estimates within 0-{IMPACT_MAX:g}")
    ok(f"saved test results: PR-AUC {selected['pr_auc']:.4f}, ROC-AUC {selected['roc_auc']:.3f} "
       f"({evaluation['test_positives']} positives, {len(evaluation['test_cutoffs'])} test cutoffs)")
    ok("asset rankings: " + ", ".join(f"{n} {risk['dates'][n]['date']} ({risk['dates'][n]['assets_scored']} assets)"
                                      for n in scoring))
    ok(f"SHAP explanations ({explainer['model_type']}, {explainer['sample_rows']} CVEs)")

    # Render every page of the real app with Streamlit's own test runner (no browser needed).
    from streamlit.testing.v1 import AppTest

    problems = []
    for page in DASHBOARD_PAGES:
        app = AppTest.from_file(str(ROOT / APP_ENTRY), default_timeout=180)
        app.run()
        app.switch_page(f"pages/{page}.py")
        app.run()
        if app.exception:
            problems.append(f"{page}: {app.exception[0].value}")
        elif not app.title:
            problems.append(f"{page}: the page rendered no title")
    if problems:
        print("\n".join("      - " + p for p in problems), flush=True)
        sys.exit("a dashboard page failed to render with the saved results")
    ok(f"all {len(DASHBOARD_PAGES)} dashboard pages render with the saved results: {', '.join(DASHBOARD_PAGES)}")
    return 0


def run_checks(mode):
    log_path = RUN_DIR / "check.log"
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    with open(log_path, "w", encoding="utf-8") as log:
        result = subprocess.run([sys.executable, "-m", "src.services.launcher", "check", "--mode", mode], cwd=ROOT,
                                env=child_environment(), stderr=log)
    if result.returncode != 0:
        tail = log_path.read_text(encoding="utf-8", errors="replace").strip().splitlines()[-12:]
        fail(8, "The saved models or results could not be used. Last messages:", *(f"    {line}" for line in tail),
             f"(full log: {relative(log_path)})")


# -----------------------------------------------------------------------------
# Step 7: the dashboard
# -----------------------------------------------------------------------------
def http_ok(path, expected, host="127.0.0.1", port=PORT, timeout=3):
    """HTTP 200 and the expected text in the response (local proxies are bypassed)."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://{host}:{port}{path}", timeout=timeout) as response:
            body = response.read(500_000).decode("utf-8", "replace")
            return response.status == 200 and expected.lower() in body.lower()
    except (OSError, ValueError):
        return False


def check_host(host):
    return "127.0.0.1" if host in ("0.0.0.0", "127.0.0.1", "localhost", "", "::") else host


def wait_until_healthy(process, host):
    """'healthy', 'exited' (the server stopped) or 'timeout'."""
    deadline = time.monotonic() + HEALTH_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return "exited"
        if http_ok("/_stcore/health", "ok", check_host(host)) and http_ok("/", "<!doctype html", check_host(host)):
            return "healthy"
        time.sleep(1)
    return "timeout"


def wait_for_exit(process):
    while True:  # short waits keep Ctrl+C responsive on Windows too
        try:
            return process.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            continue


def stop_process(process):
    """Stop the server: it received the same Ctrl+C, so give it time to stop by itself,
    then ask it to terminate, then kill it."""
    grace = 10 if stop_signal == "INT" else 0
    deadline = time.monotonic() + grace
    while process.poll() is None and time.monotonic() < deadline:
        time.sleep(0.2)
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def banner(host):
    return "\n".join([
        "====================================================",
        " CYBERSECURITY RISK PREDICTION",
        "====================================================",
        " Application status : RUNNING",
        f" Dashboard          : http://localhost:{PORT}",
        f" Host binding       : {host}:{PORT}",
        "====================================================",
    ])


def run_dashboard(host):
    command = [sys.executable, "-m", "streamlit", "run", APP_ENTRY,
               "--server.address", host, "--server.port", str(PORT), "--server.headless", "true",
               "--server.fileWatcherType", "none", "--browser.gatherUsageStats", "false"]
    process = subprocess.Popen(command, cwd=ROOT, env=child_environment(), stderr=subprocess.STDOUT)
    try:
        health = wait_until_healthy(process, host)
        if health == "exited":
            fail(9, f"The dashboard process exited during start-up (exit code {process.returncode}); "
                    "see its messages above.")
        if health == "timeout":
            fail(9, f"The dashboard did not pass its health check within {HEALTH_TIMEOUT_SECONDS} seconds",
                 f"(http://127.0.0.1:{PORT}/_stcore/health and the main page).")
        say("\n" + banner(host) + "\n")
        info("Press Ctrl+C to stop the dashboard.")
        if host != "127.0.0.1":
            note(f"Bound to {host}: other devices on your network may be able to open it. This is a")
            note("local development server; leave HOST unset to keep it on this computer only.")
        code = wait_for_exit(process)
        if code != 0:
            fail(code, f"The dashboard stopped unexpectedly (exit code {code}); see the messages above.")
        info("The dashboard stopped.")
    except KeyboardInterrupt:
        say()
        info("Stopping the dashboard ...")
        stop_process(process)
        info("Dashboard stopped.")
        raise
    finally:
        if process.poll() is None:
            stop_process(process)


# -----------------------------------------------------------------------------
# Main start-up sequence
# -----------------------------------------------------------------------------
def install_signal_handlers():
    def stop_requested(signum, frame):
        global stop_signal
        stop_signal = "TERM"
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, signal.default_int_handler)  # Ctrl+C, even if it was ignored at start
    if not WINDOWS:
        signal.signal(signal.SIGTERM, stop_requested)
    if hasattr(signal, "SIGBREAK"):  # Ctrl+Break on Windows
        signal.signal(signal.SIGBREAK, signal.default_int_handler)


def start():
    global current_step
    install_signal_handlers()
    host = os.environ.get("HOST", "").strip() or "127.0.0.1"
    force = "pipeline" if is_true(os.environ.get("FORCE_PIPELINE")) else \
        "retrain" if is_true(os.environ.get("FORCE_RETRAIN")) else "none"
    lock, dashboard_started = None, False
    say("Cybersecurity Risk Prediction Using Machine Learning - starting")
    say(f"Project folder: {ROOT}")
    try:
        step(1, "System checks")
        for required in ("requirements.txt", APP_ENTRY, "src/services/pipeline.py", "config/project_config.yaml"):
            if not (ROOT / required).is_file():
                fail(2, f"A required project file is missing: {required}")
        ok(f"Project files found (dashboard entry point: {APP_ENTRY}, pipeline: src/services/pipeline.py)")
        lock = acquire_lock()
        ok("No other copy of the launcher is running for this project")
        if port_in_use(PORT, host):
            fail_port_in_use()
        ok(f"Port {PORT} is free")

        step(2, "Python environment")
        check_python()

        step(3, "Python packages")
        ensure_requirements()

        step(4, "Public data")
        plan = run_plan(force)
        mode, start_stage, reasons = "full", None, []
        if plan["action"] == "download":
            bundle = plan["results_bundle"]
            if force == "none" and bundle["complete"]:
                mode = "results"
                note("No local copy of the public data was found in data/raw.")
                note(f"The repository includes the results of the documented run (data snapshot {bundle['snapshot']}):")
                note("the dashboard shows those results. To rebuild everything from the public sources")
                note("(internet needed, about 40 minutes and 4.5 GB of memory) start with:")
                note(f"    {option_example('FORCE_PIPELINE=1')}")
            else:
                note(plan["reasons"][0])
                info("Downloading the missing files (only those; a complete first download takes 15-25 minutes) ...")
                run_child([sys.executable, "-m", "src.data.download"], 10, "The public data could not be downloaded")
                ok("Public data complete (data/raw)")
                start_stage, reasons = "ingest", ["new public data was downloaded: every stage that depends on it "
                                                  "is rebuilt"]
        else:
            ok("All public data files are present in data/raw (snapshot reused, no download needed)")
            if plan["action"] != "none":
                start_stage, reasons = plan["action"], plan["reasons"]

        step(5, "Pipeline: data preparation, training, evaluation, explanations")
        if mode == "results":
            ok("Skipped: using the results included in the repository (no local data to rebuild them from)")
        elif start_stage:
            for reason in reasons:
                info(reason)
            info(f"Running the pipeline from stage '{start_stage}' (about 15 minutes for all stages) ...")
            current_step = f"Pipeline (stage '{start_stage}' onwards)"
            run_child([sys.executable, "-m", "src.services.pipeline", "--from", start_stage, "--skip-download"], 7,
                      f"The pipeline failed (it was started from stage '{start_stage}')")
            after = run_plan("none")
            if after["action"] != "none":
                fail(7, "The pipeline finished, but some results are still missing or out of date:", *after["reasons"])
            ok("Pipeline finished; every stage's outputs are present and up to date")
        else:
            ok(plan["summary"])
            info(f"Reusing the existing data, models, evaluation and explanations "
                 f"(to re-train: {option_example('FORCE_RETRAIN=1')})")

        step(6, "Checking models, results and dashboard pages")
        run_checks(mode)

        step(7, "Dashboard")
        if port_in_use(PORT, host):
            fail_port_in_use()
        info(f"Starting Streamlit: {APP_ENTRY} on {host}:{PORT} (local development server)")
        dashboard_started = True
        run_dashboard(host)
        return 0
    except LaunchError as error:
        print_failure(error)
        return error.code
    except KeyboardInterrupt:
        if not dashboard_started:
            say()
            info(f"Interrupted during: {current_step} (finished work is kept and reused next time).")
        return EXIT_TERMINATED if stop_signal == "TERM" else EXIT_INTERRUPTED
    finally:
        if lock:
            release_lock(lock)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Start the Cybersecurity Risk Prediction dashboard.")
    commands = parser.add_subparsers(dest="command")
    plan = commands.add_parser("plan", help="(internal) print which data and stages are needed, as JSON")
    plan.add_argument("--force", choices=["none", "retrain", "pipeline"], default="none")
    check = commands.add_parser("check", help="(internal) check that the saved models and results can be used")
    check.add_argument("--mode", choices=["full", "results"], default="full")
    args = parser.parse_args(argv)
    if args.command == "plan":
        return plan_command(args.force)
    if args.command == "check":
        return check_command(args.mode)
    return start()


if __name__ == "__main__":
    sys.exit(main())
