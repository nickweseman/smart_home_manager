#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Stops and removes the Smart Home Manager Windows Startup scheduled task.
#>
param(
    [string]$TaskName = "SmartHomeManager"
)

$ErrorActionPreference = "Stop"

$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($null -eq $existing) {
    Write-Host "Scheduled task '$TaskName' is not installed." -ForegroundColor Yellow
    exit 0
}

if ($existing.State -eq "Running") {
    Write-Host "Stopping '$TaskName'..."
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
}

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Write-Host "Removed scheduled task '$TaskName'." -ForegroundColor Green
