#!/usr/bin/env bash
# Run the Cybersecurity Risk Prediction prototype on Linux (or macOS) with Conda.
#
#   scripts/run_linux.sh setup       create or update the Conda environment
#   scripts/run_linux.sh pipeline    run the whole pipeline (extra options are passed on,
#                                    e.g. --skip-download or --from train)
#   scripts/run_linux.sh dashboard   start the dashboard on http://localhost:8080
#   scripts/run_linux.sh test        run the automated tests
set -euo pipefail

ENV_NAME="cyber-risk-prediction"
cd "$(dirname "$0")/.."

if ! command -v conda >/dev/null 2>&1; then
    echo "Conda was not found. Install Miniconda (https://docs.conda.io/en/latest/miniconda.html) and open a new terminal." >&2
    exit 1
fi
# Make 'conda activate' work inside this script.
eval "$(conda shell.bash hook)"

env_exists() {
    conda env list | awk '{print $1}' | grep -qx "$ENV_NAME"
}

setup() {
    if env_exists; then
        echo "Updating the Conda environment '$ENV_NAME'..."
        conda env update -n "$ENV_NAME" -f environment.yml --prune
    else
        echo "Creating the Conda environment '$ENV_NAME' (first time only, a few minutes)..."
        conda env create -f environment.yml
    fi
}

activate() {
    if ! env_exists; then
        setup
    fi
    conda activate "$ENV_NAME"
}

command="${1:-help}"
shift || true
case "$command" in
    setup)
        setup
        ;;
    pipeline)
        activate
        python -m src.services.pipeline "$@"
        ;;
    dashboard)
        activate
        if [ ! -f artifacts/risk/scoring_summary.json ]; then
            echo "Note: no results yet - the dashboard will show empty states. Run: scripts/run_linux.sh pipeline"
        fi
        streamlit run app/streamlit_app.py --server.port "${PORT:-8080}" --server.address 127.0.0.1 "$@"
        ;;
    test)
        activate
        python -m pytest -q "$@"
        ;;
    *)
        sed -n '2,8p' "$0"
        ;;
esac
