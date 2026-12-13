$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host "SentinelAI laptop setup" -ForegroundColor Cyan
$PythonExe = Join-Path $Root ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    $Launcher = Get-Command py -ErrorAction SilentlyContinue
    if ($Launcher) {
        $Selected = $null
        foreach ($Version in @("3.12", "3.13", "3.14")) {
            & py "-$Version" --version *> $null
            if ($LASTEXITCODE -eq 0) { $Selected = $Version; break }
        }
        if ($Selected) { & py "-$Selected" -m venv .venv }
        else { & py -m venv .venv }
    } else {
        $Python = Get-Command python -ErrorAction SilentlyContinue
        if (-not $Python) { throw "Install Python 3.12+ and reopen PowerShell." }
        & python -m venv .venv
    }
    if ($LASTEXITCODE -ne 0) { throw "Could not create .venv." }
}
if (-not (Test-Path $PythonExe)) { throw "Virtual environment Python not found." }

Write-Host "Upgrading pip..."
& $PythonExe -m pip install --upgrade pip
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed." }

Write-Host "Installing dependencies..."
& $PythonExe -m pip install -r (Join-Path $Root "requirements.txt")
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }

Write-Host "Initializing local SQLite database..."
& $PythonExe -m core.database
if ($LASTEXITCODE -ne 0) { throw "Database initialization failed." }

Write-Host ""
Write-Host "Setup completed successfully." -ForegroundColor Green
Write-Host "Employee portal: .\.venv\Scripts\python.exe -m mobile_app.app"
Write-Host "SOC dashboard:   .\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501"
