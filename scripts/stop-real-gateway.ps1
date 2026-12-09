# Stop the native Eclipse gateway started by start-real-gateway.ps1 (only that process, by PID file).
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..").Path
$pidFile = Join-Path $root 'data\gateway-real\gateway.pid'
if (-not (Test-Path $pidFile)) { Write-Output 'not running (no pid file)'; exit 0 }
$id = [int](Get-Content $pidFile)
$p = Get-Process -Id $id -ErrorAction SilentlyContinue
if ($p -and $p.ProcessName -eq 'gateway' -and $p.Path -like "$root*") {
    Stop-Process -Id $id -Confirm:$false
    Write-Output "stopped gateway pid $id"
} else {
    Write-Output "pid $id is not the Eclipse gateway; nothing stopped"
}
Remove-Item $pidFile -Confirm:$false
