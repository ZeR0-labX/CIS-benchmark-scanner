param([switch]$Demo, [switch]$Offline)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

# Propagate native Docker exit codes as terminating PowerShell errors.
function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker returned exit code $LASTEXITCODE" }
}

function New-RandomHex([int]$Count) {
    $bytes = New-Object byte[] $Count
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) }
    finally { $random.Dispose() }
    return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

Invoke-Docker compose version
Invoke-Docker info --format '{{.ServerVersion}}' | Out-Null
# Create deployment credentials once so reruns preserve access to existing data.
if (-not (Test-Path -LiteralPath '.env')) {
    $demoValue = if ($Demo) { 1 } else { 0 }
    $content = @(
        "CIS_SECRET_KEY=$(New-RandomHex 32)"
        "CIS_DB_PASSWORD=$(New-RandomHex 20)"
        "CIS_BOOTSTRAP_PASSWORD=$(New-RandomHex 16)"
        'CIS_BOOTSTRAP_USER=admin'
        'CIS_PORT=8080'
        "CIS_DEMO=$demoValue"
    ) -join "`n"
    $file = [IO.File]::Open((Join-Path (Get-Location) '.env'), [IO.FileMode]::CreateNew)
    try {
        $bytes = [Text.Encoding]::UTF8.GetBytes($content + "`n")
        $file.Write($bytes, 0, $bytes.Length)
    }
    finally { $file.Dispose() }
}
New-Item -ItemType Directory -Path 'deploy/credentials' -Force | Out-Null
if (-not (Test-Path -LiteralPath 'deploy/assets.json')) {
    Set-Content -LiteralPath 'deploy/assets.json' -Value '[]' -Encoding Ascii
}
if (-not (Test-Path -LiteralPath 'deploy/severity.json')) {
    Set-Content -LiteralPath 'deploy/severity.json' -Value '{}' -Encoding Ascii
}
# Use the bundled images for offline installs. Online installs use the shared Compose build.
if ($Offline) {
    Invoke-Docker load -i images.tar
}
else {
    Invoke-Docker compose pull db
    Invoke-Docker compose build web
}
# Bring up the database before importing packs and starting the web and worker services.
Invoke-Docker compose up -d --wait --no-build db
Invoke-Docker compose run --rm --no-deps init
Invoke-Docker compose up -d --wait --no-build --no-deps --pull never web worker
Invoke-Docker compose ps
Write-Output 'Web http://127.0.0.1:8080 by default. Bootstrap account is in .env.'
