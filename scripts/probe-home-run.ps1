# Home-vantage node health probe runner (Windows, current user).
# Invoked hourly by the Task Scheduler job registered by probe-home-setup.ps1.
# The secret is DPAPI-encrypted at rest, decrypted only in memory, passed to
# the prober through the environment, and cleared afterwards. Logs carry
# timestamps and the prober's count summary only -- never hosts or the secret.
$ErrorActionPreference = 'Stop'
$Repo = Split-Path -Parent $PSScriptRoot
$StateDir = Join-Path $env:LOCALAPPDATA 'cf-worker-quota'
$SecretFile = Join-Path $StateDir 'health-secret.dpapi'
$LogFile = Join-Path $StateDir 'probe-home.log'
function Log([string]$Message) {
  New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
  Add-Content -Path $LogFile -Value ((Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' ' + $Message)
}
try {
  if (-not (Test-Path $SecretFile)) { throw 'secret not set up; run scripts\probe-home-setup.ps1' }
  # Never probe with a stale or diverged node list: the Worker rejects a
  # whole report containing entries it does not have configured.
  & git -C $Repo pull --ff-only --quiet
  if ($LASTEXITCODE -ne 0) { throw 'git pull --ff-only failed; not probing' }
  $secure = Get-Content -Raw $SecretFile | ConvertTo-SecureString
  $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
  try {
    $env:NODE_HEALTH_SECRET = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    $out = & node (Join-Path $Repo 'scripts\probe-nodes.mjs') --source home --url 'https://aa.xiluobo.eu.org' 2>&1
    if ($LASTEXITCODE -ne 0) { throw ('prober failed: ' + ($out | Select-Object -Last 1)) }
    Log ($out | Select-Object -Last 1)
  } finally {
    Remove-Item Env:NODE_HEALTH_SECRET -ErrorAction SilentlyContinue
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
  }
} catch {
  Log ('ERROR ' + $_.Exception.Message)
  exit 1
}
