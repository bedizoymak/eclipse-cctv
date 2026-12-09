# Start the Eclipse gateway natively on Windows for the authorised real Tapo cameras.
#
# Why native: inside the Docker VM on this server an unrelated network (eclipseiso_egress,
# 192.168.0.0/20) shadows the camera LAN 192.168.1.0/24, so containers cannot reach the cameras.
# That network is not ours and must not be changed (see KNOWN_ISSUES.md).
#
# Secrets: the camera password comes from the server vault entry "kamera" and exists only in the
# environment of the gateway process (ECLIPSE_SECRET_CAMERA_PASSWORD) - never in argv, files or logs.
# Exposure: every listener is bound to 127.0.0.1 (local API 18091, ICE UDP 18565). Nothing is
# reachable from the LAN or the Internet. Recording and motion subscriptions are off for real
# cameras (config/gateway.real.json), so no real footage is written to disk.
#
# Usage:  scripts\start-real-gateway.ps1 [-EnrollToken <one-time token>] [-LatencySEI] [-MaxMainPerDevice 4]
#         scripts\stop-real-gateway.ps1
param([string]$EnrollToken = '', [switch]$LatencySEI, [int]$MaxMainPerDevice = 4)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$kasa = 'C:\Users\Bediz\Documents\Kasa\kasa.ps1'
$base = Join-Path $root 'data\gateway-real'
foreach ($d in 'data', 'keys', 'recordings', 'secrets') { New-Item -ItemType Directory -Force (Join-Path $base $d) | Out-Null }
$pidFile = Join-Path $base 'gateway.pid'
if (Test-Path $pidFile) {
    $old = Get-Process -Id ([int](Get-Content $pidFile)) -ErrorAction SilentlyContinue
    if ($old -and $old.ProcessName -eq 'gateway') { Write-Output "already running (pid $($old.Id))"; exit 0 }
}
if ($EnrollToken) {
    [IO.File]::WriteAllText((Join-Path $base 'secrets\enroll_token'), $EnrollToken)
}
$exe = Join-Path $root 'services\bin\gateway.exe'
$log = Join-Path $base 'gateway.log'
$err = Join-Path $base 'gateway.err.log'
$sei = if ($LatencySEI) { '1' } else { '0' }
$inner = @"
`$env:ECLIPSE_GATEWAY_CONFIG='$root\config\gateway.real.json';
`$env:ECLIPSE_CLOUD_URL='ws://127.0.0.1:18080/ws/gateway';
`$env:ECLIPSE_DATA_DIR='$base\data'; `$env:ECLIPSE_KEYS_DIR='$base\keys';
`$env:ECLIPSE_RECORDINGS_DIR='$base\recordings'; `$env:ECLIPSE_SECRETS_DIR='$base\secrets';
`$env:ECLIPSE_LOCAL_API_ADDR='127.0.0.1:18091'; `$env:ECLIPSE_ICE_BIND_IP='127.0.0.1';
`$env:ECLIPSE_ICE_UDP_PORT='18565'; `$env:ECLIPSE_ICE_PUBLIC_IPS='127.0.0.1';
`$env:ECLIPSE_TURN_URLS='turn:127.0.0.1:18478?transport=udp'; `$env:ECLIPSE_STUN_URLS='stun:127.0.0.1:18478';
`$env:ECLIPSE_LATENCY_SEI='$sei'; `$env:ECLIPSE_MAX_MAIN_PER_DEVICE='$MaxMainPerDevice';
`$p = Start-Process -FilePath '$exe' -ArgumentList 'run' -WorkingDirectory '$base' -WindowStyle Hidden -RedirectStandardError '$log' -RedirectStandardOutput '$err' -PassThru;
Set-Content -Path '$pidFile' -Value `$p.Id; Write-Output ('started gateway pid ' + `$p.Id)
"@ -replace "`r?`n", ' '
& $kasa calistir kamera ECLIPSE_SECRET_CAMERA_PASSWORD $inner
