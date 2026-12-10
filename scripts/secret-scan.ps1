# Eclipse CCTV secret scan.
# Checks every tracked/staged file (and optionally extra paths) for:
#   1. the real camera password, taken from the vault at runtime (never printed),
#   2. the lab secrets in secrets/ (db password, TURN secret, sim camera password),
#   3. generic patterns: PEM private keys, credentials embedded in URLs.
# Prints only file names and finding types - never secret values.
#
# Usage:  powershell -File scripts\secret-scan.ps1 [-Paths extra1,extra2]
#   Uses the vault (kasa) automatically for the camera password; no prompt.
param([string[]]$Paths = @(), [switch]$Inner)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

if (-not $Inner) {
    $kasa = 'C:\Users\Bediz\Documents\Kasa\kasa.ps1'
    $extra = ''
    if ($Paths.Count -gt 0) { $extra = " -Paths '" + ($Paths -join "','") + "'" }
    $innerCmd = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Inner$extra"
    if (Test-Path $kasa) {
        & $kasa calistir kamera ECLIPSE_SECRET_CAMERA_PASSWORD $innerCmd
    } else {
        Write-Warning 'vault not found; scanning without the real camera password'
        & powershell -NoProfile -ExecutionPolicy Bypass -File $PSCommandPath -Inner @Paths
    }
    exit $LASTEXITCODE
}

Push-Location $root
try {
    $files = @(git ls-files --cached --others --exclude-standard) + $Paths | Sort-Object -Unique
    $needles = @{}
    if ($env:ECLIPSE_SECRET_CAMERA_PASSWORD) { $needles['camera_password(vault)'] = $env:ECLIPSE_SECRET_CAMERA_PASSWORD }
    foreach ($n in 'db_password', 'turn_secret', 'sim_camera_password', 'wrong_password') {
        $p = Join-Path $root "secrets\$n"
        if (Test-Path $p) {
            $v = (Get-Content -Raw $p).Trim()
            if ($v.Length -ge 6) { $needles["lab:$n"] = $v }
        }
    }
    $patterns = @{
        'pem_private_key' = '-----BEGIN (EC |RSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----'
        'age_secret_key'  = 'AGE-SECRET-KEY-(PQ-)?1[0-9A-Z]{20,}'
        'url_credentials' = '[a-z]+://[^/\s:@"''<>]+:[^/\s@"''<>*]{3,}@'
    }
    $findings = 0
    foreach ($f in $files) {
        $full = Join-Path $root $f
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
        if ((Get-Item -LiteralPath $full).Length -gt 20MB) { continue }
        # open with FileShare.ReadWrite so files being written by other processes can still be scanned
        $fs = [System.IO.File]::Open($full, 'Open', 'Read', 'ReadWrite')
        try { $text = (New-Object System.IO.StreamReader($fs)).ReadToEnd() } finally { $fs.Dispose() }
        foreach ($k in $needles.Keys) {
            if ($text.Contains($needles[$k])) { Write-Output "FINDING $k in $f"; $findings++ }
        }
        foreach ($k in $patterns.Keys) {
            if ($text -match $patterns[$k]) {
                # documented placeholders are allowed
                $m = $Matches[0]
                if ($k -eq 'url_credentials' -and $m -match '(USER|PASS|PW|user:pass|\$\{|<|example)') { continue }
                Write-Output "FINDING $k in $f"; $findings++
            }
        }
    }
    Write-Output ("secret-scan: {0} files, {1} needles (camera_password from vault: {2}), {3} findings" -f $files.Count, $needles.Count, [bool]$env:ECLIPSE_SECRET_CAMERA_PASSWORD, $findings)
    if ($findings -gt 0) { exit 1 }
} finally { Pop-Location }
