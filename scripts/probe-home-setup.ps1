# One-time setup for the home-vantage node health probe (Windows).
# Run from a clone of this repository, as the Windows user who will stay
# logged in:  powershell -ExecutionPolicy Bypass -File scripts\probe-home-setup.ps1
#
# You will be asked (hidden input) for NODE_HEALTH_SECRET -- the SAME long
# random value you put in the GitHub Actions secret. It is stored only
# DPAPI-encrypted for your Windows user, never in plaintext, and this script
# never prints it. Requires Node.js 24+ and git on PATH.
#
# Disable:  Disable-ScheduledTask -TaskName 'cf-worker-quota home probe'
# Remove:   Unregister-ScheduledTask -TaskName 'cf-worker-quota home probe' -Confirm:$false
#           then delete %LOCALAPPDATA%\cf-worker-quota
$ErrorActionPreference = 'Stop'
foreach ($cmd in 'node', 'git') {
  if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { throw "$cmd not found on PATH" }
}
$StateDir = Join-Path $env:LOCALAPPDATA 'cf-worker-quota'
New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
$secure = Read-Host 'NODE_HEALTH_SECRET (same value as the GitHub Actions secret)' -AsSecureString
if ($secure.Length -lt 24) { throw 'secret looks too short; use a long random value (24+ characters)' }
# ConvertFrom-SecureString without -Key uses DPAPI for the current user.
$secure | ConvertFrom-SecureString | Set-Content -Path (Join-Path $StateDir 'health-secret.dpapi') -NoNewline

$runner = Join-Path $PSScriptRoot 'probe-home-run.ps1'
$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
  -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $runner + '"')
# Hourly at :37, offset from the GitHub workflow's :07.
$at = (Get-Date).Date.AddHours((Get-Date).Hour).AddMinutes(37)
if ($at -le (Get-Date)) { $at = $at.AddHours(1) }
$trigger = New-ScheduledTaskTrigger -Once -At $at -RepetitionInterval (New-TimeSpan -Hours 1)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
  -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName 'cf-worker-quota home probe' -Action $action -Trigger $trigger `
  -Settings $settings -Description 'Hourly node health probe, home vantage' -Force | Out-Null
Write-Host 'Done. First run now to verify...'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $runner
if ($LASTEXITCODE -ne 0) { throw 'first probe failed; see %LOCALAPPDATA%\cf-worker-quota\probe-home.log' }
Write-Host 'Home probe registered (hourly at :37) and first report sent.'
