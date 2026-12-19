#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs Smart Home Manager as an always-on Windows Startup task (NT AUTHORITY\SYSTEM).
.DESCRIPTION
    Registers a Windows Scheduled Task named "SmartHomeManager" that starts automatically
    at boot (before login), runs hidden with highest privileges for Npcap/ARP enforcement,
    auto-restarts on failure, and has no 72-hour execution timeout.
#>
param(
    [string]$TaskName = "SmartHomeManager",
    [string]$BindHost = "127.0.0.1",
    [int]$Port = 8000,
    [switch]$StartNow
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$RunnerScript = Join-Path $ProjectRoot "scripts\run_server.ps1"

if (-not (Test-Path $PythonExe)) {
    throw "Virtual environment not found at $PythonExe. Create .venv and install requirements first."
}
if (-not (Test-Path $RunnerScript)) {
    throw "Runner script not found at $RunnerScript."
}

$Action = New-ScheduledTaskAction `
    -Execute "powershell.exe" `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$RunnerScript`" -BindHost $BindHost -Port $Port" `
    -WorkingDirectory $ProjectRoot

$Trigger = New-ScheduledTaskTrigger -AtStartup

$Principal = New-ScheduledTaskPrincipal `
    -UserId "NT AUTHORITY\SYSTEM" `
    -LogonType ServiceAccount `
    -RunLevel Highest

$Settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -MultipleInstances Parallel `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -ExecutionTimeLimit (New-TimeSpan -Days 0)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Principal $Principal `
    -Settings $Settings `
    -Description "Smart Home Manager LAN device & group pause controller (FastAPI + ARP enforcer)." `
    -Force | Out-Null

# Set Author to _Nick in valid Task Scheduler XSD order (after <Date>, before <Description>)
$xml = [xml](Export-ScheduledTask -TaskName $TaskName)
$regInfo = $xml.Task.RegistrationInfo
$ns = $xml.DocumentElement.NamespaceURI
$authorNode = $regInfo.SelectSingleNode("*[local-name()='Author']")
if ($null -eq $authorNode) {
    $authorNode = $xml.CreateElement("Author", $ns)
    $descNode = $regInfo.SelectSingleNode("*[local-name()='Description']")
    if ($null -ne $descNode) {
        $regInfo.InsertBefore($authorNode, $descNode) | Out-Null
    } else {
        $regInfo.AppendChild($authorNode) | Out-Null
    }
}
$authorNode.InnerText = "_Nick"
Register-ScheduledTask -TaskName $TaskName -Xml $xml.OuterXml -Force | Out-Null

Write-Host "Installed scheduled task '$TaskName' (runs at startup as SYSTEM, bound to ${BindHost}:${Port}, Author=_Nick, no timeout)." -ForegroundColor Green

if ($StartNow) {
    Write-Host "Starting '$TaskName' now..."
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 2
    Get-ScheduledTask -TaskName $TaskName | Format-Table TaskName, State -AutoSize
} else {
    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  1. If uvicorn is still running in another terminal, stop it with Ctrl+C."
    Write-Host "  2. Start the background service:  Start-ScheduledTask -TaskName $TaskName"
    Write-Host "  3. Tail logs:                     Get-Content smart_home_manager.log -Tail 30 -Wait"
    Write-Host "  4. Tip (OneDrive): Right-click this project folder -> 'Always keep on this device'."
}
