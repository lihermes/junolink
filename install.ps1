# JunoLink installer (Windows). Run from the extracted release folder:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1 -RootPath D:\path\to\project
# Optional: -Port 7788  -RegisterTask (logon autostart via Task Scheduler)
# Never overwrites an existing junolink.config.json.
param(
  [string]$RootPath = "",
  [int]$Port = 7788,
  [switch]$RegisterTask
)
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

$node = Get-Command node -ErrorAction SilentlyContinue
if (-not $node) { throw "Node.js 18+ not found on PATH. Install it first: https://nodejs.org" }
Write-Host "node: $(node --version)"

$configPath = Join-Path $here "junolink.config.json"
if (Test-Path $configPath) {
  Write-Host "config exists, leaving it untouched: $configPath"
} else {
  if (-not $RootPath) { $RootPath = Read-Host "Folder to authorize as root 'project' (absolute path)" }
  if (-not (Test-Path $RootPath)) { throw "RootPath does not exist: $RootPath" }
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  function New-Token { $b = New-Object byte[] 32; $rng.GetBytes($b); ($b | ForEach-Object { $_.ToString("x2") }) -join "" }
  $cfg = [ordered]@{
    token = New-Token
    readonlyToken = New-Token
    port = $Port
    bind = "tailscale"
    roots = @(@{ name = "project"; path = ($RootPath -replace "\\", "/"); write = $false })
    allowExec = $false
    execAllowlist = @("git")
    execCommands = @{}
    execTimeoutMs = 600000
    auditLog = "junolink-audit.log"
    maxParallelJobs = 2
    dangerousApproval = $true
  }
  $json = $cfg | ConvertTo-Json -Depth 5
  # UTF-8 WITHOUT BOM: JSON.parse in junolink.js does not strip a BOM.
  [IO.File]::WriteAllText($configPath, $json, (New-Object Text.UTF8Encoding($false)))
  Write-Host "wrote $configPath (random token + readonlyToken generated; keep them secret)"
  Write-Host "next: for TLS run 'tailscale cert <machine>.<tailnet>.ts.net' and add tls.cert/tls.key to the config"
}

if ($RegisterTask) {
  $action = New-ScheduledTaskAction -Execute $node.Source -Argument "`"$here\junolink-watchdog.js`"" -WorkingDirectory $here
  $trigger = New-ScheduledTaskTrigger -AtLogOn
  Register-ScheduledTask -TaskName "JunoLink-Autostart" -Action $action -Trigger $trigger -Force | Out-Null
  Write-Host "registered scheduled task JunoLink-Autostart (watchdog at logon)"
}

Write-Host "start now:  node junolink-watchdog.js   (or: node junolink.js)"
Write-Host "phone status page (phone must be on your tailnet): https://<machine>.<tailnet>.ts.net:$Port/dashboard?token=<readonlyToken>"
