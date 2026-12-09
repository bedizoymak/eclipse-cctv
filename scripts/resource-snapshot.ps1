# Eclipse CCTV - host resource snapshot (read-only).
# Appends one CSV row per sample to reports/baseline/resources.csv (or -Out path).
# Usage: scripts\resource-snapshot.ps1 [-Label baseline] [-Samples 5] [-IntervalSec 2]
param(
  [string]$Label = 'sample',
  [int]$Samples = 1,
  [int]$IntervalSec = 2,
  [string]$Out = "$PSScriptRoot\..\reports\baseline\resources.csv"
)
$ErrorActionPreference = 'Stop'
[System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::InvariantCulture
if (-not (Test-Path $Out)) {
  'timestamp,label,cpu_pct,ram_used_gb,ram_total_gb,disk_c_free_gb,disk_d_free_gb,gpu_util_pct,gpu_mem_mib,net_rx_mbps,net_tx_mbps,docker_eclipse_cpu_pct,docker_eclipse_mem_mib' | Out-File -Encoding utf8 $Out
}
function Get-NetBytes {
  $s = Get-NetAdapterStatistics -ErrorAction SilentlyContinue | Where-Object { $_.ReceivedBytes -gt 0 }
  [pscustomobject]@{ rx = ($s | Measure-Object ReceivedBytes -Sum).Sum; tx = ($s | Measure-Object SentBytes -Sum).Sum; t = Get-Date }
}
for ($i = 0; $i -lt $Samples; $i++) {
  $n1 = Get-NetBytes
  $cpu = (Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average
  Start-Sleep -Seconds $IntervalSec
  $n2 = Get-NetBytes
  $dt = ($n2.t - $n1.t).TotalSeconds
  $rx = [math]::Round((($n2.rx - $n1.rx) * 8 / 1e6) / $dt, 2)
  $tx = [math]::Round((($n2.tx - $n1.tx) * 8 / 1e6) / $dt, 2)
  $os = Get-CimInstance Win32_OperatingSystem
  $tot = [math]::Round($os.TotalVisibleMemorySize / 1MB, 2)
  $used = [math]::Round(($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB, 2)
  $c = [math]::Round((Get-PSDrive C).Free / 1GB, 1)
  $d = [math]::Round((Get-PSDrive D -ErrorAction SilentlyContinue).Free / 1GB, 1)
  $g = (nvidia-smi --query-gpu=utilization.gpu,memory.used --format=csv,noheader,nounits) -split ',\s*'
  $dcpu = 0.0; $dmem = 0.0
  $stats = docker stats --no-stream --format '{{.Name}};{{.CPUPerc}};{{.MemUsage}}' 2>$null | Where-Object { $_ -like 'eclipse-cctv*' }
  foreach ($line in $stats) {
    $parts = $line -split ';'
    $dcpu += [double]($parts[1] -replace '%', '')
    $m = ($parts[2] -split '/')[0].Trim()
    if ($m -match '([\d\.]+)\s*GiB') { $dmem += [double]$Matches[1] * 1024 } elseif ($m -match '([\d\.]+)\s*MiB') { $dmem += [double]$Matches[1] } elseif ($m -match '([\d\.]+)\s*KiB') { $dmem += [double]$Matches[1] / 1024 }
  }
  $row = '{0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10},{11},{12}' -f (Get-Date -Format 's'), $Label, $cpu, $used, $tot, $c, $d, $g[0], $g[1], $rx, $tx, [math]::Round($dcpu, 2), [math]::Round($dmem, 1)
  Add-Content -Encoding utf8 -Path $Out -Value $row
  $row
}

