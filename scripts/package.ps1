$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker returned exit code $LASTEXITCODE" }
}

# Use build-only configuration values, then restore the caller's environment.
$oldDb = $env:CIS_DB_PASSWORD
$oldKey = $env:CIS_SECRET_KEY
try {
    $env:CIS_DB_PASSWORD = 'build-only'
    $env:CIS_SECRET_KEY = 'build-only'
    Invoke-Docker compose pull db
    Invoke-Docker compose build web
}
finally {
    $env:CIS_DB_PASSWORD = $oldDb
    $env:CIS_SECRET_KEY = $oldKey
}
# Label the archive with the architecture of the image that will run on the target host.
$arch = Invoke-Docker image inspect cis-scanner:1.1 --format '{{.Architecture}}'
if ($arch -notmatch '^(amd64|arm64)$') { throw "Unsupported image architecture: $arch" }
$output = Join-Path (Get-Location) "dist/cis-scanner-1.1-linux-$arch.tar.gz"
New-Item -ItemType Directory -Path 'dist' -Force | Out-Null
$stage = Join-Path (Get-Location) ('dist/stage-' + [Guid]::NewGuid())
New-Item -ItemType Directory -Path $stage, "$stage/scripts", "$stage/deploy" | Out-Null
Copy-Item -LiteralPath 'compose.yaml','README.md','README.zh-CN.md','DEPLOY.md' -Destination $stage
Copy-Item -LiteralPath 'scripts/deploy.sh','scripts/deploy.ps1' -Destination "$stage/scripts"
Copy-Item -LiteralPath 'deploy/assets.example.json','deploy/collector.example.json','deploy/severity.example.json' -Destination "$stage/deploy"
Copy-Item -LiteralPath 'scanner/collector.py' -Destination "$stage/deploy/collector.py"
# Bundle both images and remove only the known staging files after packaging.
Invoke-Docker save -o "$stage/images.tar" cis-scanner:1.1 postgres:16-alpine
& tar.exe -C $stage -czf $output .
if ($LASTEXITCODE -ne 0) { throw 'Cannot package images' }
foreach ($relative in @('images.tar','compose.yaml','README.md','README.zh-CN.md','DEPLOY.md','scripts/deploy.ps1','scripts/deploy.sh',
                        'deploy/assets.example.json','deploy/collector.example.json','deploy/severity.example.json',
                        'deploy/collector.py','scripts','deploy')) {
    Remove-Item -LiteralPath (Join-Path $stage $relative)
}
Remove-Item -LiteralPath $stage
Get-FileHash -LiteralPath $output -Algorithm SHA256
