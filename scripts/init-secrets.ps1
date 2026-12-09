# Creates per-installation random secrets in .\secrets (gitignored). Never overwrites existing files.
# No default passwords exist anywhere in the project. The REAL camera password is never stored
# here: it stays in the server vault ("kamera") and is injected at runtime by start-real-gateway.ps1.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$dir = Join-Path $root 'secrets'
New-Item -ItemType Directory -Force $dir | Out-Null
function New-Secret([int]$bytes = 32) {
  $b = New-Object byte[] $bytes
  [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
  return (($b | ForEach-Object { $_.ToString('x2') }) -join '')
}
function Write-Secret($name, $value) {
  $p = Join-Path $dir $name
  if (Test-Path $p) { Write-Host "exists: secrets\$name"; return }
  [IO.File]::WriteAllText($p, $value, (New-Object Text.UTF8Encoding($false)))
  Write-Host "created: secrets\$name"
}
$dbpw = New-Secret 24
Write-Secret 'db_password' $dbpw
if (-not (Test-Path (Join-Path $dir 'database_url'))) {
  $pw = (Get-Content (Join-Path $dir 'db_password') -Raw).Trim()
  Write-Secret 'database_url' "postgres://eclipse:$pw@postgres:5432/eclipse?sslmode=disable"
}
Write-Secret 'turn_secret' (New-Secret 32)
Write-Secret 'sim_camera_password' (New-Secret 12)
Write-Secret 'enroll_token' ''
Write-Secret 'wrong_password' (New-Secret 8)  # deliberately wrong simulator password (negative tests)
# MediaMTX config with the simulator read password as a SHA-256 hash (image has no shell).
$mtx = Join-Path $dir 'mediamtx.yml'
if (-not (Test-Path $mtx)) {
  $pw = (Get-Content (Join-Path $dir 'sim_camera_password') -Raw).Trim()
  $hash = [Convert]::ToBase64String([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($pw)))
  $tmpl = Get-Content (Join-Path $root 'simulator\mediamtx.yml.tmpl') -Raw
  [IO.File]::WriteAllText($mtx, $tmpl.Replace('__SIM_PASS_SHA256__', $hash), (New-Object Text.UTF8Encoding($false)))
  Write-Host 'created: secrets\mediamtx.yml'
}

