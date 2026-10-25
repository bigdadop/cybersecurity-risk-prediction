"""Start the project the way a user does and check that the dashboard really works.

    python scripts/smoke_test.py                         # run.ps1 on Windows, run.sh elsewhere
    python scripts/smoke_test.py --launcher run.command  # the macOS double-click file
    python scripts/smoke_test.py --launcher launcher     # the shared launcher in .venv

The GitHub Actions workflow (.github/workflows/ci.yml) runs it on Windows, macOS and
Linux; it works on your own computer too. Only the standard library is used. It only
stops processes it started itself: if port 8080 is already in use, it stops with an
error and leaves that program alone.

What is checked:
  1. the launcher prints "Application status : RUNNING" within the time limit;
  2. http://127.0.0.1:8080/_stcore/health answers "ok" and the dashboard page is served;
  3. an interrupt stops everything: the launcher exits with code 130, port 8080 is free
     again and the launcher's lock file is gone.
     - macOS/Linux: Ctrl+C as a terminal sends it (SIGINT to the whole process group).
     - Windows: a program can send another process group Ctrl+Break, but not Ctrl+C, so
       the shared launcher (--launcher launcher) is sent Ctrl+Break, which it handles
       like Ctrl+C. Windows PowerShell reacts to Ctrl+Break itself, so for run.ps1 only
       steps 1-2 are checked and the process tree is then ended with taskkill.
"""

import argparse
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.services.launcher import LOCK_FILE, PORT, http_ok, port_in_use  # noqa: E402 (standard library only)

WINDOWS = os.name == "nt"
RUNNING = "Application status : RUNNING"
FAILURE = "FAILED during"
EXIT_INTERRUPTED = 130
LAUNCHERS = ["run.ps1", "run.sh", "run.command", "launcher"]


def launcher_command(name):
    if name == "run.ps1":
        return ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                str(ROOT / "run.ps1")]
    if name == "run.sh":
        return ["bash", str(ROOT / "run.sh")]
    if name == "run.command":
        return [str(ROOT / "run.command")]  # run directly, as Terminal does: needs its executable bit
    python = ROOT / ".venv" / ("Scripts/python.exe" if WINDOWS else "bin/python")
    return [str(python), "-m", "src.services.launcher"]


def start(command):
    """Start the launcher in its own process group, so it can be interrupted on its own."""
    group = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if WINDOWS else {"start_new_session": True}
    return subprocess.Popen(command, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, **group)


def follow_output(process, running, lines):
    """Show the launcher's output, keep it, and notice the RUNNING banner."""
    for raw in iter(process.stdout.readline, b""):
        line = raw.decode("utf-8", "replace").rstrip()
        print(f"  | {line}", flush=True)
        lines.append(line)
        if RUNNING in line:
            running.set()


def interrupt(process):
    if WINDOWS:
        process.send_signal(signal.CTRL_BREAK_EVENT)
    else:
        os.killpg(process.pid, signal.SIGINT)


def end_tree(process):
    """Force-stop the launcher and everything it started."""
    if WINDOWS:
        if process.poll() is None:
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], capture_output=True)
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass  # the whole group has already exited
    try:
        process.wait(timeout=30)
    except subprocess.TimeoutExpired:
        process.kill()


def port_released(seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not port_in_use(PORT):
            return True
        time.sleep(0.5)
    return False


def passed(text):
    print(f"PASS  {text}", flush=True)


def failed(text):
    print(f"FAIL  {text}", flush=True)
    return 1


def smoke_test(name, timeout_minutes):
    if port_in_use(PORT):
        return failed(f"port {PORT} is already in use; stop that program first (this test leaves it alone)")
    command = launcher_command(name)
    print(f"Starting: {' '.join(command)}", flush=True)
    started = time.monotonic()
    process = start(command)
    running, lines = threading.Event(), []
    reader = threading.Thread(target=follow_output, args=(process, running, lines), daemon=True)
    reader.start()
    try:
        deadline = started + timeout_minutes * 60
        while not running.wait(1):
            if process.poll() is not None:
                reader.join(5)
                return failed(f"the launcher exited with code {process.returncode} before reporting RUNNING")
            if time.monotonic() > deadline:
                return failed(f"the launcher did not report RUNNING within {timeout_minutes:g} minutes")
        passed(f"the launcher reported RUNNING after {time.monotonic() - started:.0f} s")
        false_alarms = [line.strip() for line in lines if FAILURE in line]
        if false_alarms:
            return failed(f"the launcher started but printed a failure message: {false_alarms[0]}")

        if not http_ok("/_stcore/health", "ok"):
            return failed(f"http://127.0.0.1:{PORT}/_stcore/health did not answer 'ok'")
        if not http_ok("/", "<!doctype html"):
            return failed(f"http://127.0.0.1:{PORT}/ did not serve the dashboard page")
        passed(f"http://127.0.0.1:{PORT} answers: health check 'ok', dashboard page served")

        if name == "run.ps1":
            end_tree(process)
            print("NOTE  run.ps1 was ended with taskkill; the interrupt is checked with --launcher launcher",
                  flush=True)
            if not port_released(30):
                return failed(f"port {PORT} is still in use after the launcher was ended")
            passed(f"port {PORT} is free again")
            return 0

        try:
            interrupt(process)
        except OSError as error:  # e.g. no console to deliver Ctrl+Break through
            return failed(f"could not send the interrupt to the launcher: {error}")
        try:
            code = process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            return failed("the launcher did not stop within 60 s of the interrupt")
        reader.join(5)
        if code != EXIT_INTERRUPTED:
            return failed(f"the launcher exited with code {code} after the interrupt (expected {EXIT_INTERRUPTED})")
        passed(f"the interrupt ({'Ctrl+Break' if WINDOWS else 'Ctrl+C'}) stopped the launcher (exit code {code})")
        if not port_released(15):
            return failed(f"port {PORT} is still in use after the launcher stopped")
        if LOCK_FILE.exists():
            return failed(f"the lock file {LOCK_FILE.relative_to(ROOT).as_posix()} was not removed")
        passed(f"port {PORT} is free again and the lock file is gone")
        return 0
    finally:
        end_tree(process)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Start the project with a launcher and check the dashboard.")
    parser.add_argument("--launcher", choices=LAUNCHERS, default="run.ps1" if WINDOWS else "run.sh")
    parser.add_argument("--timeout", type=float, default=30, help="minutes to wait for RUNNING (default 30)")
    args = parser.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    return smoke_test(args.launcher, args.timeout)


if __name__ == "__main__":
    sys.exit(main())
