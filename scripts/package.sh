#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
docker compose version
# Supply temporary compose interpolation values for build commands only.
CIS_SECRET_KEY=build-only CIS_DB_PASSWORD=build-only docker compose pull db
CIS_SECRET_KEY=build-only CIS_DB_PASSWORD=build-only docker compose build web
arch="$(docker image inspect cis-scanner:1.1 --format '{{.Architecture}}')"
mkdir -p dist
# Use an isolated staging directory and copy only files needed for offline installation.
stage="$(mktemp -d)"
cleanup() {
  rm -f -- "$stage/images.tar" "$stage/compose.yaml" "$stage/README.md" "$stage/README.zh-CN.md" "$stage/DEPLOY.md" \
    "$stage/scripts/deploy.sh" "$stage/scripts/deploy.ps1" "$stage/deploy/assets.example.json" \
    "$stage/deploy/collector.example.json" "$stage/deploy/severity.example.json" "$stage/deploy/collector.py"
  rmdir -- "$stage/scripts" "$stage/deploy" "$stage"
}
trap cleanup EXIT
mkdir "$stage/scripts" "$stage/deploy"
cp compose.yaml README.md README.zh-CN.md DEPLOY.md "$stage/"
cp scripts/deploy.sh scripts/deploy.ps1 "$stage/scripts/"
cp deploy/assets.example.json deploy/collector.example.json deploy/severity.example.json "$stage/deploy/"
cp scanner/collector.py "$stage/deploy/collector.py"
# Export both images so the target host can start the stack without a registry.
docker save -o "$stage/images.tar" cis-scanner:1.1 postgres:16-alpine
output="dist/cis-scanner-1.1-linux-$arch.tar.gz"
tar -C "$stage" -czf "$output" .
printf '%s\n' "$output"
