# Soak test for the native real-camera gateway: keeps live E2E sessions open for -Minutes, samples
# the gateway's memory/CPU every 30 s and restarts the eclipse-cctv cloud container at the given
# minute marks, then reads the gateway log to measure how fast it reconnected.
# Read-only towards the cameras (one shared sub-stream upstream per camera, frames are only counted).
# Usage: scripts\soak.ps1 -Gateway gw_xxx -Cams CAM-01,CAM-02,CAM-03,CAM-04 -Minutes 20 -RestartAt 5,12
param(
  [Parameter(Mandatory)] [string]$Gateway,
  [string]$Cams = 'CAM-01,CAM-02,CAM-03,CAM-04',
  [int]$Minutes = 20,
  [int[]]$RestartAt = @(5, 12),
  [string]$Out = ''
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $Out) { $Out = Join-Path $root 'reports\soak' }
New-Item -ItemType Directory -Force $Out | Out-Null
$probe = Join-Path $root 'services\bin\probe.exe'
$pidFile = Join-Path $root 'data\gateway-real\gateway.pid'
$gwLog = Join-Path $root 'data\gateway-real\gateway.log'
$gwPid = [int](Get-Content $pidFile -Raw).Trim()
$gp = Get-Process -Id $gwPid
if ($gp.ProcessName -ne 'gateway') { throw "pid $gwPid is not the gateway" }

$secs = $Minutes * 60
$probeOut = Join-Path $Out 'soak-probe.json'
$args = @('live', '--state-dir', (Join-Path $root 'data\lab\probe'), '--gw', $Gateway, '--cams', $Cams,
  '--stream', 'sub', '--secs', "$secs", '--loopback', '--out', $probeOut)
$p = Start-Process -FilePath $probe -ArgumentList $args -PassThru -WindowStyle Hidden `
  -RedirectStandardOutput (Join-Path $Out 'soak-probe.stdout.txt') -RedirectStandardError (Join-Path $Out 'soak-probe.err.txt')

$samples = New-Object System.Collections.Generic.List[object]
$restarts = New-Object System.Collections.Generic.List[object]
$t0 = Get-Date
$cpu0 = $gp.TotalProcessorTime.TotalSeconds
$cores = [Environment]::ProcessorCount
$pending = [System.Collections.Generic.List[int]]::new(); $RestartAt | ForEach-Object { $pending.Add($_) }
while (-not $p.HasExited) {
  Start-Sleep -Seconds 30
  $gp.Refresh()
  $el = ((Get-Date) - $t0).TotalSeconds
  $cpu = $gp.TotalProcessorTime.TotalSeconds
  $samples.Add([pscustomobject]@{
      t_s = [math]::Round($el); ws_mb = [math]::Round($gp.WorkingSet64 / 1MB, 1)
      private_mb = [math]::Round($gp.PrivateMemorySize64 / 1MB, 1)
      cpu_pct_host = [math]::Round(100 * ($cpu - $cpu0) / 30 / $cores, 2); handles = $gp.HandleCount
    })
  $cpu0 = $cpu
  if ($pending.Count -gt 0 -and $el -ge $pending[0] * 60) {
    $pending.RemoveAt(0)
    $rt = (Get-Date).ToUniversalTime()
    # docker writes progress to stderr; run it through cmd so PowerShell does not treat that as an error
    cmd /c "docker compose -p eclipse-cctv restart cloud >NUL 2>&1"
    if ($LASTEXITCODE -ne 0) { Write-Warning "cloud restart exited with $LASTEXITCODE" }
    $restarts.Add([pscustomobject]@{ at_utc = $rt.ToString('o'); t_s = [math]::Round($el) })
  }
}
$p.WaitForExit()

# Reconnect time: first "connected to cloud" log line after each restart command.
$lines = Get-Content $gwLog | Where-Object { $_ -match '"msg":"connected to cloud"' }
$connects = foreach ($l in $lines) { if ($l -match '"time":"([^"]+)"') { [datetimeoffset]::Parse($Matches[1]).UtcDateTime } }
foreach ($r in $restarts) {
  $at = [datetime]::Parse($r.at_utc).ToUniversalTime()
  $next = $connects | Where-Object { $_ -gt $at } | Sort-Object | Select-Object -First 1
  $r | Add-Member reconnect_s ($(if ($next) { [math]::Round(($next - $at).TotalSeconds, 1) } else { $null }))
}
$res = Get-Content $probeOut -Raw | ConvertFrom-Json
$summary = [pscustomobject]@{
  started_utc = $t0.ToUniversalTime().ToString('o'); minutes = $Minutes; cameras = $Cams
  sessions = $res.sessions | Select-Object camera, ok, fps, loss_pct, frames, error
  ws_mb_first = $samples[0].ws_mb; ws_mb_last = $samples[-1].ws_mb
  ws_mb_max = ($samples | Measure-Object ws_mb -Maximum).Maximum
  cpu_pct_host_avg = [math]::Round(($samples | Measure-Object cpu_pct_host -Average).Average, 2)
  cloud_restarts = $restarts; samples = $samples
}
$summary | ConvertTo-Json -Depth 5 | Set-Content -Encoding utf8 (Join-Path $Out 'soak-summary.json')
$summary | Select-Object minutes, ws_mb_first, ws_mb_last, ws_mb_max, cpu_pct_host_avg | Format-List
$restarts | Format-Table
$res.sessions | Select-Object camera, ok, fps, loss_pct, error | Format-Table
