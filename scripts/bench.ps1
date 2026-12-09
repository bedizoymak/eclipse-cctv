# Progressive benchmark driver (Benchmarks A-D = 1/4/9/18 cameras, main vs sub).
# Runs the headless probe client (real E2E WebRTC sessions: signed offer/answer, DTLS-SRTP) against
# one gateway and samples the gateway process (CPU/RAM) plus host CPU while sessions run.
# The probe never decodes or stores video: it only counts frames/bytes and reads the optional
# latency SEI timestamps. No footage is retained.
#
# Usage: scripts\bench.ps1 -Gateway gw_xxx -Prefix CAM -Stages 1,4,9,18 -Streams sub,main -Secs 30 `
#                          -GatewayPid 1234 [-Relay] [-Label real]
param(
  [Parameter(Mandatory)] [string]$Gateway,
  [string]$Prefix = 'CAM',
  [int[]]$Stages = @(1, 4, 9, 18),
  [string[]]$Streams = @('sub', 'main'),
  [int]$Secs = 30,
  [int]$GatewayPid = 0,
  [string]$ContainerName = '',
  [switch]$Relay,
  [string]$Label = 'real',
  [int]$StaggerMs = 300,
  [int]$PauseSec = 15
)
$ErrorActionPreference = 'Stop'
$inv = [Globalization.CultureInfo]::InvariantCulture
$root = (Resolve-Path "$PSScriptRoot\..").Path
$probe = Join-Path $root 'services\bin\probe.exe'
$outDir = Join-Path $root "reports\bench\$Label"
New-Item -ItemType Directory -Force $outDir | Out-Null
$cores = [Environment]::ProcessorCount
$summary = @()

function Get-HostCpu { (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average }
function Get-ContainerStats([string]$name) {
  $s = (& docker stats --no-stream --format '{{.CPUPerc}}|{{.MemUsage}}' $name 2>$null)
  if (-not $s) { return $null }
  $p = $s.Split('|'); $cpu = [double]::Parse($p[0].TrimEnd('%'), $inv)
  $m = $p[1].Split('/')[0].Trim()
  $mb = if ($m -match '([\d.]+)GiB') { [double]::Parse($Matches[1], $inv) * 1024 } elseif ($m -match '([\d.]+)MiB') { [double]::Parse($Matches[1], $inv) } else { 0 }
  return @{ cpu = $cpu; mb = $mb }
}

foreach ($stream in $Streams) {
  foreach ($n in $Stages) {
    $cams = (1..$n | ForEach-Object { '{0}-{1:D2}' -f $Prefix, $_ }) -join ','
    $tag = "{0}-{1}cam-{2}{3}" -f $Label, $n, $stream, $(if ($Relay) { '-relay' } else { '' })
    $out = Join-Path $outDir "$tag.json"
    $args = @('live', '--state-dir', (Join-Path $root 'data\lab\probe'), '--gw', $Gateway, '--cams', $cams,
      '--stream', $stream, '--secs', "$Secs", '--stagger', "$($StaggerMs)ms", '--out', $out)
    if ($Relay) { $args += '--relay' } else { $args += '--loopback' }
    $gp = if ($GatewayPid) { Get-Process -Id $GatewayPid } else { $null }
    $cpu0 = if ($gp) { $gp.TotalProcessorTime.TotalSeconds } else { 0 }
    $t0 = Get-Date
    $p = Start-Process -FilePath $probe -ArgumentList $args -PassThru -WindowStyle Hidden `
      -RedirectStandardError (Join-Path $outDir "$tag.err.txt")
    $samples = @()
    while (-not $p.HasExited) {
      Start-Sleep -Seconds 3
      $row = @{ host = Get-HostCpu }
      if ($GatewayPid) { $g = Get-Process -Id $GatewayPid; $row.mb = $g.WorkingSet64 / 1MB }
      if ($ContainerName) { $c = Get-ContainerStats $ContainerName; if ($c) { $row.ccpu = $c.cpu; $row.mb = $c.mb } }
      $samples += [pscustomobject]$row
    }
    $wall = ((Get-Date) - $t0).TotalSeconds
    $gwCpuPct = $null
    if ($gp) { $gp.Refresh(); $gwCpuPct = [math]::Round(100 * ($gp.TotalProcessorTime.TotalSeconds - $cpu0) / $wall / $cores, 2) }
    if ($ContainerName) { $gwCpuPct = [math]::Round((($samples | Measure-Object ccpu -Average).Average) / $cores, 2) }
    $res = if (Test-Path $out) { Get-Content -Raw $out | ConvertFrom-Json } else { $null }
    $s = if ($res) { $res.summary } else { $null }
    $row = [pscustomobject]@{
      run = $tag; cameras = $n; stream = $stream; relay = [bool]$Relay
      succeeded = if ($res) { $res.succeeded } else { 0 }
      gw_cpu_pct_of_host = $gwCpuPct
      gw_mem_mb_max = [math]::Round((($samples | Measure-Object mb -Maximum).Maximum), 1)
      host_cpu_avg = [math]::Round((($samples | Measure-Object host -Average).Average), 1)
      first_frame_ms_avg = if ($s) { $s.first_frame_ms_avg } else { $null }
      first_frame_ms_max = if ($s) { $s.first_frame_ms_max } else { $null }
      fps_avg = if ($s) { $s.fps_avg } else { $null }
      kbps_total = if ($s) { $s.kbps_total } else { $null }
      latency_avg_ms = if ($s) { $s.latency_avg_ms } else { $null }
      latency_p95_ms_max = if ($s) { $s.latency_p95_ms_max } else { $null }
      loss_pct_max = if ($res) { ($res.sessions | Measure-Object loss_pct -Maximum).Maximum } else { $null }
      wall_s = [math]::Round($wall, 1)
    }
    $summary += $row
    Write-Output ($row | ConvertTo-Json -Compress)
    Start-Sleep -Seconds $PauseSec   # let shared upstreams idle-release between stages
  }
}
$summary | Export-Csv -NoTypeInformation -Path (Join-Path $outDir "summary-$(Get-Date -Format yyyyMMdd-HHmmss).csv")
