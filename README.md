# CIS Benchmark Scanner

English · [简体中文](README.zh-CN.md)

Author: Ethan Zeng

A read-only CIS configuration assessment platform for registered Docker, Kubernetes, and Ubuntu assets. It supports versioned rule packs, parallel scans, severity filtering, evidence inspection, individual and bulk reviews, Excel import and export, and review carryover from a selected historical scan.

## Quick start

Install Docker Engine or Docker Desktop in Linux container mode, with Docker Compose V2. The first build needs access to the image registry and PyPI.

| Platform | Start the demo |
| --- | --- |
| Linux | `bash scripts/deploy.sh --demo` |
| Windows PowerShell | `.\scripts\deploy.ps1 -Demo` |

Open `http://127.0.0.1:8080` and sign in with the bootstrap account and password generated in `.env`. Approve a bundled rule pack, then select a matching demo asset and profile. Omit the demo flag for a standard installation. After the first setup, change `CIS_DEMO` in `.env` and recreate the application services to change modes.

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

This release supports single-project deployments with an operator-managed asset inventory. Enterprise OIDC, dynamic Vault credentials, a separate privileged proxy, Swarm manager failover, immutable off-system audit storage, review attachments, and supplemental manual evidence collection are planned integrations. The million-record performance target still needs load testing. Uploads can use ClamAV and may be configured to reject files when the scanner is unavailable.

## Local verification

```bash
python -m pip install -r requirements.lock
python -m unittest discover -s tests -v
```

For a local run, set `CIS_SECRET_KEY` to at least 32 characters and `CIS_BOOTSTRAP_PASSWORD` to at least 12 characters. Set `CIS_DEMO=1` to enable demo targets. Run `python -m scanner init`, then start `python -m scanner worker` and `python -m scanner serve` in separate terminals. The development server binds to loopback.
