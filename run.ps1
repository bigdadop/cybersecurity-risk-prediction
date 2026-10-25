<#
.SYNOPSIS
    Start the Cybersecurity Risk Prediction project on Windows:   .\run.ps1

.DESCRIPTION
    Finds Python 3.12 or 3.13 (3.12 recommended) and creates the project-local virtual
    environment .venv on the first run. Everything else - packages, data, models, checks
    and the dashboard on http://localhost:8080 - is done by the shared launcher
    src\services\launcher.py, which run.sh (macOS/Linux) uses as well.
    Stop the dashboard with Ctrl+C.

.NOTES
    If Windows refuses to run the script ("running scripts is disabled on this system"),
    start it this way instead. It applies only to this one PowerShell process and changes
    no system setting:
        powershell -NoProfile -ExecutionPolicy Bypass -File .\run.ps1

    Options are environment variables, for example:
        $env:FORCE_RETRAIN = "1"; .\run.ps1
    FORCE_RETRAIN, FORCE_PIPELINE, HOST, PYTHON and NVD_API_KEY are described in README.md.
#>
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$LauncherArgs
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$Root = $PSScriptRoot
$VenvDir = Join-Path $Root ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"

function Write-Info([string]$Text) { Write-Host "      $Text" }

function Stop-WithError([string[]]$Lines) {
    Write-Host ""
    Write-Host "FAILED during: Python environment" -ForegroundColor Red
    foreach ($line in $Lines) { Write-Host "  $line" }
    exit 4
}

function Invoke-Quietly([string]$Exe, [string[]]$Arguments) {
    # Runs a program and returns its output, or $null if it fails or does not exist.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $Exe @Arguments 2>$null
        if ($LASTEXITCODE -eq 0) { return (($output | Out-String).Trim()) }
        return $null
    } catch {
        return $null
    } finally {
        $ErrorActionPreference = $previous
    }
}

function Get-PythonProblem([string]$Exe, [string[]]$PrefixArgs) {
    # Returns why an interpreter cannot be used, or an empty string if it can.
    $minor = Invoke-Quietly $Exe ($PrefixArgs + @("-c", "import sys; print('%d.%d' % sys.version_info[:2])"))
    if (-not $minor) {
        if ($Exe -like "*WindowsApps*") { return "is the Microsoft Store placeholder, not a real Python" }
        if ($PrefixArgs.Count -gt 0) { return "found no installed Python $($PrefixArgs[0].TrimStart('-'))" }
        return "does not run"
    }
    if (@("3.12", "3.13") -notcontains $minor) { return "is Python $minor (this project needs 3.12 or 3.13)" }
    $venvCheck = Invoke-Quietly $Exe ($PrefixArgs + @("-c", "import venv, ensurepip; print('ok')"))
    if ($venvCheck -ne "ok") { return "is Python $minor without the venv/ensurepip modules" }
    return ""
}

function Get-CondaEnvPython {
    # Python of the Conda environment named in environment.yml, if it exists.
    $conda = $null
    if ($env:CONDA_EXE -and (Test-Path -LiteralPath $env:CONDA_EXE)) { $conda = $env:CONDA_EXE }
    elseif (Get-Command conda -ErrorAction SilentlyContinue) { $conda = "conda" }
    if (-not $conda) { return $null }
    $nameLine = Get-Content -LiteralPath (Join-Path $Root "environment.yml") | Where-Object { $_ -match "^name:\s*(\S+)" } |
        Select-Object -First 1
    if (-not $nameLine) { return $null }
    $envName = ($nameLine -replace "^name:\s*", "").Trim()
    $listing = Invoke-Quietly $conda @("env", "list")
    if (-not $listing) { return $null }
    foreach ($line in ($listing -split "`r?`n")) {
        $parts = $line.Trim() -split "\s+"
        if ($parts.Count -ge 2 -and $parts[0] -eq $envName) {
            $python = Join-Path $parts[-1] "python.exe"
            if (Test-Path -LiteralPath $python) { return $python }
        }
    }
    return $null
}

function Find-BasePython {
    # Returns @(exe, prefixArgs) of the first usable interpreter, or $null.
    $candidates = New-Object System.Collections.ArrayList
    if ($env:PYTHON) {
        $problem = Get-PythonProblem $env:PYTHON @()
        if ($problem) { Stop-WithError @("PYTHON=$($env:PYTHON) cannot be used: it $problem.") }
        return @($env:PYTHON, @())
    }
    $pyLauncher = Get-Command py -CommandType Application -ErrorAction SilentlyContinue
    foreach ($version in @("3.12", "3.13")) {
        if ($pyLauncher) { [void]$candidates.Add(@($pyLauncher.Path, @("-$version"))) }
        if ($version -eq "3.12") {
            $condaPython = Get-CondaEnvPython
            if ($condaPython) { [void]$candidates.Add(@($condaPython, @())) }
        }
    }
    foreach ($name in @("python", "python3")) {
        $command = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($command) { [void]$candidates.Add(@($command.Path, @())) }
    }
    foreach ($candidate in $candidates) {
        $exe = $candidate[0]
        $prefixArgs = [string[]]$candidate[1]
        $problem = Get-PythonProblem $exe $prefixArgs
        if (-not $problem) { return @($exe, $prefixArgs) }
        Write-Info "skipped $exe $($prefixArgs -join ' '): it $problem"
    }
    return $null
}

Write-Host "Preparing Python for: $Root"
if (Test-Path -LiteralPath $VenvPython) {
    $problem = Get-PythonProblem $VenvPython @()
    if ($problem -eq "does not run") {
        Stop-WithError @("The virtual environment .venv exists, but its Python does not start",
            "(the interpreter it was created from may have been removed or upgraded).",
            "Rename or delete the .venv folder and run .\run.ps1 again to recreate it.")
    }
    if ($problem -like "is Python*needs*") {
        Stop-WithError @(".venv $problem.", "Rename or delete the .venv folder and run .\run.ps1 again.")
    }
    Write-Info "Using the existing virtual environment .venv"
} else {
    if (Test-Path -LiteralPath $VenvDir) {
        Stop-WithError @("$VenvDir exists but is not a usable virtual environment (no Scripts\python.exe).",
            "Rename or delete it and run .\run.ps1 again.")
    }
    Write-Info "Looking for Python 3.12 or 3.13 (3.12 recommended) that can create virtual environments ..."
    $base = Find-BasePython
    if (-not $base) {
        Stop-WithError @("No suitable Python (3.12 or 3.13 with the venv module) was found.",
            "Install Python 3.12 from https://www.python.org/downloads/windows/ (tick 'Add python.exe to PATH')",
            "or with: winget install Python.Python.3.12 - then open a new PowerShell window and run .\run.ps1.",
            "To use a specific interpreter: `$env:PYTHON = 'C:\path\to\python.exe'; .\run.ps1")
    }
    $baseExe = $base[0]
    $baseArgs = [string[]]$base[1]
    Write-Info "Creating .venv with $baseExe $($baseArgs -join ' ') ..."
    $ErrorActionPreference = "Continue"  # see the note at the hand-over below
    & $baseExe @baseArgs -m venv $VenvDir
    $ErrorActionPreference = "Stop"
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $VenvPython)) {
        Stop-WithError @("Creating the virtual environment failed (exit code $LASTEXITCODE).")
    }
}

# Hand over to the shared launcher (Ctrl+C reaches it directly and stops the dashboard).
# When its output is redirected, Windows PowerShell 5.1 can turn messages that Python writes
# to stderr into PowerShell errors; with "Stop" they would end this script. Success or
# failure is decided by the launcher's exit code instead.
Set-Location -LiteralPath $Root
$ErrorActionPreference = "Continue"
$env:PYTHONUTF8 = "1"
$env:PYTHONUNBUFFERED = "1"
if ($LauncherArgs) {
    & $VenvPython -m src.services.launcher @LauncherArgs
} else {
    & $VenvPython -m src.services.launcher
}
exit $LASTEXITCODE
