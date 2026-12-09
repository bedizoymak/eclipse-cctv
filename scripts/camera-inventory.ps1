# Read-only camera inventory against the authorised Tapo cameras (192.168.1.201-218).
# Runs the gateway natively on Windows (Docker containers on this server cannot reach 192.168.1.0/24
# because an unrelated Docker network, eclipseiso_egress, owns 192.168.0.0/20 inside the Docker VM).
# The camera password comes from the server vault entry "kamera" and exists only in the
# environment of the child process (ECLIPSE_SECRET_CAMERA_PASSWORD) - never in argv, files or logs.
# Usage: scripts\camera-inventory.ps1 [-Only CAM-07] [-Play 6] [-Parallel 3] [-Out reports\inventory\x.json]
param(
  [string]$Only = '',
  [int]$Play = 6,
  [int]$Parallel = 3,
  [string]$Out = 'reports\inventory\inventory-raw.json',
  [switch]$OnvifOnly
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$kasa = 'C:\Users\Bediz\Documents\Kasa\kasa.ps1'
$outFull = Join-Path $root $Out
New-Item -ItemType Directory -Force (Split-Path $outFull) | Out-Null
$exe = Join-Path $root 'services\bin\gateway.exe'
$a = "inventory --play $Play --parallel $Parallel --out '$outFull'"
if ($Only) { $a += " --only $Only" }
if ($OnvifOnly) { $a += ' --onvif-only' }
$tmpKeys = Join-Path $env:TEMP 'eclipse-cctv-inventory-keys'
$inner = "`$env:ECLIPSE_GATEWAY_CONFIG='$root\config\gateway.real.json'; `$env:ECLIPSE_KEYS_DIR='$tmpKeys'; `$env:ECLIPSE_SECRETS_DIR='$tmpKeys\none'; & '$exe' $a 2>&1 | ForEach-Object { `$_.ToString() }"
& $kasa calistir kamera ECLIPSE_SECRET_CAMERA_PASSWORD $inner
