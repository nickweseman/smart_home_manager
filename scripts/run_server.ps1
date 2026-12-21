param(
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8000
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"

# Optional SHM_LOG_DIR (from env or .env) keeps live logs outside cloud-synced folders.
$LogDir = $env:SHM_LOG_DIR
if (-not $LogDir) {
    $envFile = Join-Path $ProjectRoot ".env"
    if (Test-Path $envFile) {
        foreach ($rawLine in (Get-Content -Path $envFile -ErrorAction SilentlyContinue)) {
            $line = $rawLine.Trim()
            if ($line -match '^SHM_LOG_DIR\s*=\s*(.+)$') {
                $LogDir = $Matches[1].Trim().Trim('"').Trim("'")
                break
            }
        }
    }
}
if ($LogDir) {
    if (-not [System.IO.Path]::IsPathRooted($LogDir)) {
        $LogDir = Join-Path $ProjectRoot $LogDir
    }
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
} else {
    $LogDir = $ProjectRoot
}

$LogFile = Join-Path $LogDir "smart_home_manager.log"
$PrevLogFile = Join-Path $LogDir "smart_home_manager.prev.log"

function Write-Log([string]$Message) {
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    Add-Content -Path $LogFile -Value "[$ts] $Message"
}

try {
    if (-not (Test-Path $PythonExe)) {
        throw "Virtual environment Python not found at $PythonExe"
    }

    # Rotate log if > 5 MB
    if ((Test-Path $LogFile) -and ((Get-Item $LogFile).Length -gt 5MB)) {
        Move-Item -Force $LogFile $PrevLogFile
    }

    # Stop any existing Smart Home Manager server or wrapper processes (makes Task Scheduler reruns clean)
    $existingProcs = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.ProcessId -ne $PID -and
        $_.CommandLine -and (
            (($_.CommandLine -like "*app.main:app*") -and ($_.Name -match "^(python|uvicorn)(\.exe)?$")) -or
            (($_.CommandLine -like "*run_server.ps1*") -and ($_.Name -match "^(powershell|pwsh)(\.exe)?$"))
        )
    }

    foreach ($proc in $existingProcs) {
        Write-Log "Stopping previous Smart Home Manager process (PID $($proc.ProcessId))..."
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
    }

    # Wait briefly for port to be released before starting the new instance
    if ($existingProcs) {
        $deadline = (Get-Date).AddSeconds(5)
        while ((Get-Date) -lt $deadline) {
            $listening = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
            if (-not $listening) { break }
            Start-Sleep -Milliseconds 250
        }
    }

    Write-Log "=== Starting Smart Home Manager (host=$BindHost port=$Port) ==="

    # PowerShell 5.1 turns native stderr (where uvicorn writes INFO logs) into a terminating error
    # if ErrorActionPreference is "Stop". Switch to "Continue" and stream unbuffered lines cleanly.
    $env:PYTHONUNBUFFERED = "1"
    $ErrorActionPreference = "Continue"
    & $PythonExe -u -m uvicorn app.main:app --host $BindHost --port $Port 2>&1 | ForEach-Object {
        Add-Content -Path $LogFile -Value "$_"
    }
    $exitCode = $LASTEXITCODE
    Write-Log "=== Smart Home Manager exited (code=$exitCode) ==="
    exit $exitCode
} catch {
    Write-Log "FATAL: $_"
    throw
}
