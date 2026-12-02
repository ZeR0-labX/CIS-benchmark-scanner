"""Command-line entry point for database setup, worker execution, and maintenance.

Author: Ethan Zeng
"""

import argparse
from getpass import getpass
import hashlib
import hmac
import json
import logging
import os
import re
import signal
import threading

from werkzeug.security import generate_password_hash

from .db import Database, encode, now
from .packs import import_pack
from .scans import worker_loop
from .settings import settings
from .web import create_app


ROLES = {"admin", "maintainer", "approver", "operator", "auditor", "viewer"}


def account(db, username, password, roles, replace=False):
    # Hash passwords before writing account records. Bootstrap calls preserve existing
    # accounts unless replacement is explicit.
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username):
        raise ValueError("invalid username")
    if not 12 <= len(password) <= 512 or not roles or set(roles) - ROLES:
        raise ValueError("password length or roles invalid")
    with db.connect(write=True) as conn:
        suffix = "UPDATE SET password=excluded.password,roles=excluded.roles" if replace else "NOTHING"
        modified = conn.execute(
            "INSERT INTO accounts VALUES(?,?,?) ON CONFLICT(username) DO " + suffix,
            (username, generate_password_hash(password, method="pbkdf2:sha256:600000"), encode(sorted(set(roles)))),
        ).rowcount
        if modified:
            db.audit(conn, "system", "account.upsert", {"username": username, "roles": sorted(set(roles))})


def bootstrap(db, config):
    # Prepare persistent storage and import bundled rule packs as drafts before starting the
    # web application.
    db.initialize()
    user = os.getenv("CIS_BOOTSTRAP_USER", "admin")
    password = os.getenv("CIS_BOOTSTRAP_PASSWORD")
    if password:
        account(db, user, password, ["admin"])
    for pack in sorted(config["packs"].glob("*.zip")):
        imported = import_pack(db, "system", pack.read_bytes(), config, trusted=True)
        logging.info("rule pack %s %s", imported["manifest"]["id"], imported["state"])
    with db.connect() as conn:
        if not conn.one("SELECT username FROM accounts LIMIT 1"):
            raise RuntimeError("create a bootstrap user with CIS_BOOTSTRAP_PASSWORD or the user command")


def verify_audit(db):
    # Recompute each event signature from its predecessor and compare the final digest with
    # the stored chain head.
    with db.connect() as conn:
        if conn.postgres:
            conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        head = conn.one("SELECT * FROM audit_head WHERE id=1")
        cursor = conn.execute("SELECT * FROM audit_events ORDER BY position")
        previous, pos = "", 0
        for row in cursor:
            pos += 1
            data = encode([previous,pos,row["created"],row["actor"],row["action"],json.loads(row["details"])])
            expected = hmac.new(db.secret.encode(), data.encode(), hashlib.sha256).hexdigest()
            if row["position"] != pos or not hmac.compare_digest(row["digest"], expected):
                raise RuntimeError(f"audit verification failed at event {pos}")
            previous = row["digest"]
        if pos != head["position"] or previous != head["digest"]:
            raise RuntimeError("audit head mismatch")
    print(encode({"position": pos, "digest": previous}))


def prune(db, days):
    # Remove expired evidence and its digest while preserving the recorded verdict and
    # associated audit trail.
    cutoff = now() - days * 86400
    with db.connect(write=True) as conn:
        results = conn.execute(
            """UPDATE results SET evidence=NULL,evidence_hash=NULL WHERE evidence IS NOT NULL AND run_id IN
               (SELECT id FROM runs WHERE finished IS NOT NULL AND finished<?)""", (cutoff,),
        ).rowcount
        previews = conn.execute("DELETE FROM previews WHERE expires<?", (now() - 30*86400,)).rowcount
        db.audit(conn, "system", "retention.prune", {"evidence":results,"previews":previews,"days":days})
    print(encode({"evidence_deleted":results,"previews_deleted":previews}))


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(prog="python -m scanner")
    steps = parser.add_subparsers(dest="action", required=True)
    steps.add_parser("init")
    steps.add_parser("worker")
    steps.add_parser("audit-verify")
    user = steps.add_parser("user")
    user.add_argument("username")
    user.add_argument("--roles", required=True)
    user.add_argument("--replace", action="store_true")
    cleanup = steps.add_parser("prune")
    cleanup.add_argument("--days", type=int, default=90)
    server = steps.add_parser("serve")
    server.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    config = settings()
    if len(config["key"]) < 32:
        parser.error("CIS_SECRET_KEY must have at least 32 characters")
    db = Database(config["db"], config["key"])
    if args.action == "init":
        bootstrap(db, config)
    elif args.action == "user":
        db.initialize()
        raw = getpass("Password (at least 12 characters): ")
        if raw != getpass("Confirm password: "):
            parser.error("passwords do not match")
        account(db, args.username, raw, args.roles.split(","), args.replace)
    elif args.action == "worker":
        done = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: done.set())
        signal.signal(signal.SIGINT, lambda *_: done.set())
        worker_loop(db, config, done)
    elif args.action == "serve":
        create_app(config).run(host="127.0.0.1", port=args.port)
    elif args.action == "audit-verify":
        verify_audit(db)
    elif args.action == "prune":
        if not 1 <= args.days <= 3650:
            parser.error("--days must be between 1 and 3650")
        prune(db, args.days)


if __name__ == "__main__":
    main()
