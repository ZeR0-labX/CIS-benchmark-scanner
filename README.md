# CIS Benchmark Scanner

English · [简体中文](README.zh-CN.md)

Author: Ethan Zeng

A read-only CIS configuration assessment platform for registered Docker, Kubernetes, and Ubuntu assets. It supports versioned rule packs, Web-managed encrypted SSH asset enrollment (password or private key with optional `sudo` / `su root` escalation), parallel scans, severity filtering, evidence inspection, individual and bulk reviews, Excel import and export, and review carryover from a selected historical scan.

## Quick start

Install Docker Engine (on Kali / Ubuntu / Debian: `sudo apt install -y docker.io docker-compose-plugin`) or Docker Desktop in Linux container mode, with Docker Compose V2. The first build needs access to the image registry and PyPI.

| Platform | Standard deployment | Start with demo assets |
| --- | --- | --- |
| Linux / Kali | `bash scripts/deploy.sh` | `bash scripts/deploy.sh --demo` |
| Windows PowerShell | `.\scripts\deploy.ps1` | `.\scripts\deploy.ps1 -Demo` |

Open `http://127.0.0.1:8080` and sign in with the bootstrap account and password generated in `.env`. Approve a bundled rule pack in **Rule Management**, enroll target hosts in **Asset Management** (or use demo assets when `--demo` is enabled), then launch a scan. After the first setup, change `CIS_DEMO` in `.env` and recreate the application services to change modes.

To update and apply database migrations after pulling new changes:

```bash
git pull origin main
docker compose build web
docker compose run --rm --no-deps init
docker compose up -d --force-recreate web worker
```

## Target setup and asset enrollment

### 1. Install the read-only collector on each Linux target

Ensure Python 3.10+ is installed on the target host, install `scanner/collector.py` to `/opt/cis-scanner/collector.py` and your configured `deploy/collector.example.json` to `/etc/cis-scanner/collector.json` (root-owned, mode `644`), and expose `cis-read-only-collector` using one of two options:

- **Reusing an existing normal or `root` SSH account (keeps interactive SSH working)**: create `/usr/bin/cis-read-only-collector` (mode `755`):
  ```bash
  sudo tee /usr/bin/cis-read-only-collector > /dev/null <<'EOF'
  #!/bin/sh
  exec /usr/bin/python3 -I /opt/cis-scanner/collector.py /etc/cis-scanner/collector.json
  EOF
  sudo chmod 755 /usr/bin/cis-read-only-collector
  ```
- **Dedicated scan-only account (recommended for production)**: configure `ForceCommand /usr/bin/python3 -I /opt/cis-scanner/collector.py /etc/cis-scanner/collector.json` in `sshd_config` (see [DEPLOY.md](DEPLOY.md)).

### 2. Enroll targets in the platform

- **Web UI (recommended)**: Open **Asset Management → Add Asset**, enter the target IP, SSH port, and username, click **Fetch Host Key** to pin the verified SSH host key, choose **SSH Password** or **SSH Private Key** (with optional passphrase), optionally select **`sudo`** or **`su root`** privilege escalation, and click **Test SSH Connection**. All passwords and private keys are encrypted at rest with Fernet derived from `CIS_SECRET_KEY` and are never returned by the API or shown in the UI.
- **File-based inventory**: You can also enroll assets via `deploy/assets.json` and `deploy/credentials/` (see [DEPLOY.md](DEPLOY.md)); both sources coexist seamlessly.

## Offline deployment

Build on an online machine using `bash scripts/package.sh` or `.\scripts\package.ps1`. The resulting `dist/cis-scanner-1.1-linux-<arch>.tar.gz` contains the application and PostgreSQL images, Compose configuration, deployment scripts, and the target collector. Extract it on a machine with the same architecture and run `bash scripts/deploy.sh --offline` or `.\scripts\deploy.ps1 -Offline`.

See the [deployment guide (Chinese)](DEPLOY.md) for target enrollment, user management, backups, and rollback. See [OpenAPI](openapi.yaml) for the HTTP API.

## Project layout

| Path | Purpose |
| --- | --- |
| `scanner/__main__.py` | CLI entry point and maintenance commands |
| `scanner/web.py`, `scanner/static/` | Flask API and browser interface |
| `scanner/scans.py`, `scanner/db.py` | Task planning, worker leases, scan snapshots, and storage |
| `scanner/packs.py`, `scanner/collector.py`, `scanner/targets.py` | Pack validation, read-only collection, and SSH transport |
| `scanner/reviews.py` | Review events, risk approval, workbook processing, and history carryover |
| `requirements.lock`, `Dockerfile`, `compose.yaml` | Locked dependencies, image build, and service orchestration |

Compose uses PostgreSQL. Local development and smoke tests can use SQLite. Browser assets require no Node.js build.

## Coverage and operational scope

The four bundled versions contain 672 controls: 159 with defined probes, 241 pending adapter work, and 272 requiring manual assessment. Pending adapter controls appear as not evaluated. Actual collection depends on target permissions, configuration, and applicability. Findings include source references and remediation guidance.

This release supports single-project deployments with Web-managed encrypted assets and/or a file-based asset inventory. Enterprise OIDC, dynamic Vault credentials, a separate privileged proxy, Swarm manager failover, immutable off-system audit storage, review attachments, and supplemental manual evidence collection are planned integrations. The million-record performance target still needs load testing. Uploads can use ClamAV and may be configured to reject files when the scanner is unavailable.

## Local verification

```bash
python -m pip install -r requirements.lock
python -m unittest discover -s tests -v
```

For a local run, set `CIS_SECRET_KEY` to at least 32 characters and `CIS_BOOTSTRAP_PASSWORD` to at least 12 characters. Set `CIS_DEMO=1` to enable demo targets. Run `python -m scanner init`, then start `python -m scanner worker` and `python -m scanner serve` in separate terminals. The development server binds to loopback.
