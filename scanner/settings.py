"""Resolve runtime configuration from environment variables shared by the web and worker processes."""

import os
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def settings():
    # Keep local development defaults separate from the paths and database URL supplied by
    # Compose.
    return {
        "db": os.getenv("CIS_DATABASE_URL", "sqlite:///scanner-data/scanner.sqlite3"),
        "key": os.getenv("CIS_SECRET_KEY", ""),
        "inventory": Path(os.getenv("CIS_INVENTORY", str(ROOT / "deploy" / "assets.json"))),
        "severity_file": Path(os.getenv("CIS_SEVERITY_FILE", str(ROOT / "deploy" / "severity.json"))),
        "credentials": Path(os.getenv("CIS_CREDENTIALS", str(ROOT / "deploy" / "credentials"))),
        "packs": Path(os.getenv("CIS_PACKS", str(ROOT / "CIS 规则集" / "导入压缩包"))),
        "demo": os.getenv("CIS_DEMO") == "1",
        "secure_cookie": os.getenv("CIS_SECURE_COOKIE") == "1",
        "clamav": os.getenv("CIS_CLAMAV", ""),
        "require_av": os.getenv("CIS_REQUIRE_AV") == "1",
        "workers": int(os.getenv("CIS_CONCURRENCY", "4")),
    }

