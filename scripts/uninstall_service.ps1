#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Stops and removes the Smart Home Manager Windows Startup scheduled task and any running server process.
#>
param(
    [string]$TaskName = "SmartHomeManager"
)

$ErrorActionPreference = "Stop"

$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -ne $existing) {
    if ($existing.State -eq "Running") {
        Write-Host "Stopping '$TaskName'..."
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
    }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "Removed scheduled task '$TaskName'." -ForegroundColor Green
} else {
    Write-Host "Scheduled task '$TaskName' is not installed." -ForegroundColor Yellow
}

# Also clean up any orphaned uvicorn/python process still serving app.main:app
$orphans = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.CommandLine -and
    ($_.CommandLine -like "*app.main:app*") -and
    ($_.Name -match "^(python|uvicorn)(\.exe)?$")
}
foreach ($proc in $orphans) {
    Write-Host "Stopping Smart Home Manager process (PID $($proc.ProcessId))..."
    Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
}
