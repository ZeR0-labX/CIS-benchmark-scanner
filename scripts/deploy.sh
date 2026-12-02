#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
# Parse deployment mode before generating any configuration.
demo=0
offline=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --demo) demo=1 ;;
    --offline) offline=1 ;;
    *) printf '%s\n' 'Usage: bash scripts/deploy.sh [--demo] [--offline]' >&2; exit 2 ;;
  esac
  shift
done
docker compose version
docker info --format '{{.ServerVersion}}' >/dev/null
# Use OS randomness for database, session, and bootstrap credentials.
hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
if [ ! -f .env ]; then
  (
    umask 077
    set -o noclobber
    {
      printf 'CIS_SECRET_KEY=%s\n' "$(hex 32)"
      printf 'CIS_DB_PASSWORD=%s\n' "$(hex 20)"
      printf 'CIS_BOOTSTRAP_PASSWORD=%s\n' "$(hex 16)"
      printf 'CIS_BOOTSTRAP_USER=admin\nCIS_PORT=8080\nCIS_DEMO=%s\n' "$demo"
    } > .env
  )
fi
# Create empty inventory and severity files only when the operator has not supplied them.
mkdir -p deploy/credentials
if [ ! -f deploy/assets.json ]; then printf '[]\n' > deploy/assets.json; fi
if [ ! -f deploy/severity.json ]; then printf '{}\n' > deploy/severity.json; fi
# Load prebuilt images offline or build the application and fetch the database image online.
if [ "$offline" -eq 1 ]; then
  docker load -i images.tar
else
  docker compose pull db
  docker compose build web
fi
# Wait for PostgreSQL before initializing the schema and starting the services.
docker compose up -d --wait --no-build db
docker compose run --rm --no-deps init
docker compose up -d --wait --no-build --no-deps --pull never web worker
docker compose ps
printf '%s\n' 'Web http://127.0.0.1:8080 by default. Bootstrap account is in .env.'
