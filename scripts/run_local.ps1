# One-command local launcher for Windows (no Docker required)
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating Python 3.11 virtual environment..."
    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
}

$env:PYTHONPATH = $Root
$env:API_BASE_URL = "http://127.0.0.1:8000"

Write-Host "Initializing database, loading policies, and seeding sample transcripts..."
.\.venv\Scripts\python.exe scripts\seed_database.py --with-samples

if (-not (Test-Path "logs")) { New-Item -ItemType Directory -Force -Path "logs" | Out-Null }

Write-Host "Starting FastAPI backend on http://127.0.0.1:8000 ..."
$apiProc = Start-Process -FilePath ".\.venv\Scripts\python.exe" `
    -ArgumentList "-m", "uvicorn", "src.api.main:app", "--host", "127.0.0.1", "--port", "8000" `
    -RedirectStandardOutput "logs\api_stdout.log" `
    -RedirectStandardError "logs\api_stderr.log" `
    -NoNewWindow `
    -PassThru

$ready = $false
for ($i = 0; $i -lt 30; $i++) {
    if ($apiProc.HasExited) {
        Write-Host "FastAPI exited unexpectedly! Error log:" -ForegroundColor Red
        Get-Content "logs\api_stderr.log"
        exit 1
    }
    try {
        $resp = Invoke-WebRequest -Uri "http://127.0.0.1:8000/health" -UseBasicParsing -TimeoutSec 2
        if ($resp.StatusCode -eq 200) {
            $ready = $true
            break
        }
    } catch {
        Start-Sleep -Milliseconds 500
    }
}

if (-not $ready) {
    Write-Host "FastAPI did not become ready in time. Check logs\api_stderr.log" -ForegroundColor Red
    if (-not $apiProc.HasExited) { Stop-Process -Id $apiProc.Id -Force }
    exit 1
}

Write-Host "FastAPI is healthy! Starting Streamlit dashboard on http://localhost:8501 ..."
try {
    .\.venv\Scripts\python.exe -m streamlit run src\dashboard\app.py --server.port 8501 --server.headless true
} finally {
    if ($apiProc -and -not $apiProc.HasExited) {
        Stop-Process -Id $apiProc.Id -Force
    }
}
