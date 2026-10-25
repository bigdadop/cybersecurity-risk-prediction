#!/usr/bin/env bash
# =============================================================================
#  run.sh - start the Cybersecurity Risk Prediction project on macOS (or Linux)
#
#      bash run.sh          then open http://localhost:8080   (Ctrl+C stops it)
#
#  This file only prepares Python: it finds Python 3.12 or 3.13 (3.12 recommended) and
#  creates the project-local virtual environment .venv on the first run. Everything
#  else - packages, data, models, checks and the dashboard - is done by the shared
#  launcher src/services/launcher.py, which run.ps1 (Windows) uses as well.
#
#  Options (environment variables):
#    FORCE_RETRAIN=1    re-train the models and redo every later stage
#    FORCE_PIPELINE=1   rebuild everything from the public data (internet needed)
#    HOST=0.0.0.0       also accept connections from other computers (default 127.0.0.1)
#    PYTHON=/path/to/python3.12   interpreter used to create .venv
#    NVD_API_KEY=...    faster NVD downloads (can also be set in .env)
# =============================================================================
# No "set -E": the ERR trap must not run inside functions and $(...) that are only used as
# conditions (bash 3.2, the default on macOS, would print false FAILED messages).
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly ROOT
readonly VENV_DIR="$ROOT/.venv"
readonly VENV_PYTHON="$VENV_DIR/bin/python"

info() { printf '      %s\n' "$*"; }

die() {
    printf '\nFAILED during: Python environment\n' >&2
    printf '  %s\n' "$@" >&2
    exit 4
}

trap 'die "The command \"$BASH_COMMAND\" (run.sh line $LINENO) failed."' ERR

python_minor() { "$1" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null; }

is_supported_minor() { case "$1" in 3.12 | 3.13) return 0 ;; *) return 1 ;; esac; }

python_problem() {  # prints why an interpreter cannot be used; prints nothing if it can
    local minor
    if ! minor="$(python_minor "$1")"; then echo "does not run"; return 0; fi
    if ! is_supported_minor "$minor"; then echo "is Python $minor (this project needs 3.12 or 3.13)"; return 0; fi
    if ! "$1" -c 'import venv, ensurepip' >/dev/null 2>&1; then
        echo "is Python $minor without the venv/ensurepip modules"
    fi
}

conda_env_python() {  # Python of the Conda environment named in environment.yml, if it exists
    local conda_cmd="" env_name prefix
    if [[ -n "${CONDA_EXE:-}" && -x "${CONDA_EXE}" ]]; then
        conda_cmd="$CONDA_EXE"
    elif command -v conda >/dev/null 2>&1; then
        conda_cmd="$(command -v conda)"
    else
        return 1
    fi
    env_name="$(sed -n 's/^name:[[:space:]]*//p' "$ROOT/environment.yml" | head -n 1)"
    [[ -n "$env_name" ]] || return 1
    prefix="$("$conda_cmd" env list 2>/dev/null | awk -v name="$env_name" '$1 == name {print $NF}')"
    [[ -n "$prefix" && -x "$prefix/bin/python" ]] || return 1
    printf '%s\n' "$prefix/bin/python"
}

find_base_python() {  # sets BASE_PYTHON to the first usable interpreter
    local candidates=() candidate problem name version seen=" "
    if [[ -n "${PYTHON:-}" ]]; then
        problem="$(python_problem "$PYTHON")"
        [[ -z "$problem" ]] || die "PYTHON=$PYTHON cannot be used: it $problem."
        BASE_PYTHON="$PYTHON"
        return 0
    fi
    for version in 3.12 3.13; do
        if command -v "python$version" >/dev/null 2>&1; then candidates+=("$(command -v "python$version")"); fi
        # Usual macOS install locations (Homebrew on Apple silicon / Intel, python.org installer)
        for candidate in "/opt/homebrew/bin/python$version" "/usr/local/bin/python$version" \
                         "/Library/Frameworks/Python.framework/Versions/$version/bin/python$version"; do
            if [[ -x "$candidate" ]]; then candidates+=("$candidate"); fi
        done
        if [[ "$version" == "3.12" ]] && candidate="$(conda_env_python)"; then candidates+=("$candidate"); fi
    done
    for name in python3 python; do
        if command -v "$name" >/dev/null 2>&1; then candidates+=("$(command -v "$name")"); fi
    done
    for candidate in ${candidates[@]+"${candidates[@]}"}; do
        case "$seen" in *" $candidate "*) continue ;; esac
        seen="$seen$candidate "
        problem="$(python_problem "$candidate")"
        if [[ -z "$problem" ]]; then
            BASE_PYTHON="$candidate"
            return 0
        fi
        info "skipped $candidate: it $problem"
    done
    return 1
}

no_python_help() {
    if [[ "$(uname -s)" == "Darwin" ]]; then
        die "No suitable Python (3.12 or 3.13 with the venv module) was found." \
            "Install Python 3.12, for example from https://www.python.org/downloads/macos/" \
            "or with Homebrew: brew install python@3.12 - then run 'bash run.sh' again." \
            "To use a specific interpreter: PYTHON=/path/to/python3.12 bash run.sh"
    fi
    die "No suitable Python (3.12 or 3.13 with the venv module) was found." \
        "Install Python 3.12 with venv support (Ubuntu/Debian: sudo apt install python3.12-venv)," \
        "or create the project's Conda environment once: conda env create -f environment.yml," \
        "or choose an interpreter: PYTHON=/path/to/python3.12 bash run.sh"
}

printf 'Preparing Python for: %s\n' "$ROOT"
if [[ -x "$VENV_PYTHON" ]]; then
    if ! venv_minor="$(python_minor "$VENV_PYTHON")"; then
        die "The virtual environment .venv exists, but its Python does not start" \
            "(the interpreter it was created from may have been removed or upgraded)." \
            "Rename or delete the .venv folder and run 'bash run.sh' again to recreate it."
    fi
    is_supported_minor "$venv_minor" || die ".venv uses Python $venv_minor, but this project needs 3.12 or 3.13." \
                                            "Rename or delete the .venv folder and run 'bash run.sh' again."
    info "Using the existing virtual environment .venv (Python $venv_minor)"
else
    [[ ! -e "$VENV_DIR" ]] || die "$VENV_DIR exists but is not a usable virtual environment (no bin/python)." \
                                  "Rename or delete it and run 'bash run.sh' again."
    info "Looking for Python 3.12 or 3.13 (3.12 recommended) that can create virtual environments ..."
    BASE_PYTHON=""
    find_base_python || no_python_help
    info "Creating .venv with $BASE_PYTHON (Python $(python_minor "$BASE_PYTHON")) ..."
    "$BASE_PYTHON" -m venv "$VENV_DIR"
fi

# Hand over to the shared launcher. "exec" replaces this script, so Ctrl+C goes straight
# to the launcher, which stops the dashboard cleanly.
cd "$ROOT"
export PYTHONUTF8=1 PYTHONUNBUFFERED=1
trap - ERR
exec "$VENV_PYTHON" -m src.services.launcher "$@"
