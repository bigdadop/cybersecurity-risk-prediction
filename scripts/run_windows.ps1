# Run the Cybersecurity Risk Prediction prototype on Windows (PowerShell) with Conda.
#
#   .\scripts\run_windows.ps1 setup       create or update the Conda environment
#   .\scripts\run_windows.ps1 pipeline    run the whole pipeline (e.g. add --skip-download)
#   .\scripts\run_windows.ps1 dashboard   start the dashboard on http://localhost:8080
#   .\scripts\run_windows.ps1 test        run the automated tests
#
# If scripts are blocked, run once:  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
param(
    [Parameter(Position = 0)][string]$Command = "help",
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest
)
$ErrorActionPreference = "Stop"
$EnvName = "cyber-risk-prediction"
Set-Location (Join-Path $PSScriptRoot "..")

if (-not (Get-Command conda -ErrorAction SilentlyContinue)) {
    Write-Error "Conda was not found. Install Miniconda and open an 'Anaconda PowerShell Prompt' (or run 'conda init powershell')."
    exit 1
}
# Make 'conda activate' work in this PowerShell session.
(& conda "shell.powershell" "hook") | Out-String | Invoke-Expression

function Test-EnvExists {
    $names = conda env list | ForEach-Object { ($_ -split "\s+")[0] }
    return $names -contains $EnvName
}

function Invoke-Setup {
    if (Test-EnvExists) {
        Write-Host "Updating the Conda environment '$EnvName'..."
        conda env update -n $EnvName -f environment.yml --prune
    } else {
        Write-Host "Creating the Conda environment '$EnvName' (first time only, a few minutes)..."
        conda env create -f environment.yml
    }
}

function Enable-Env {
    if (-not (Test-EnvExists)) { Invoke-Setup }
    conda activate $EnvName
}

switch ($Command) {
    "setup" { Invoke-Setup }
    "pipeline" { Enable-Env; python -m src.services.pipeline @Rest }
    "dashboard" {
        Enable-Env
        if (-not (Test-Path "artifacts/risk/scoring_summary.json")) {
            Write-Host "Note: no results yet - the dashboard will show empty states. Run: .\scripts\run_windows.ps1 pipeline"
        }
        streamlit run app/streamlit_app.py --server.port 8080 --server.address 127.0.0.1 @Rest
    }
    "test" { Enable-Env; python -m pytest -q @Rest }
    default { Get-Content $PSCommandPath | Select-Object -Skip 1 -First 8 }
}
