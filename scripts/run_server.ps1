param(
    [string]$BindHost = "0.0.0.0",
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$LogFile = Join-Path $ProjectRoot "smart_home_manager.log"
$PrevLogFile = Join-Path $ProjectRoot "smart_home_manager.prev.log"

if (-not (Test-Path $PythonExe)) {
    throw "Virtual environment Python not found at $PythonExe"
}

# Rotate log if > 5 MB
if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) {
    Move-Item -Force $LogFile $PrevLogFile
}

$Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
Add-Content -Path $LogFile -Value "=== Starting Smart Home Manager at $Timestamp (host=$BindHost port=$Port) ==="

& $PythonExe -m uvicorn app.main:app --host $BindHost --port $Port *>> $LogFile
