"""Shared persistence and transaction helpers for PostgreSQL and local SQLite."""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import secrets
import sqlite3
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
  username TEXT PRIMARY KEY, password TEXT NOT NULL, roles TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS login_limits (
  subject TEXT PRIMARY KEY, attempts INTEGER NOT NULL, window_start BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS packs (
  digest TEXT PRIMARY KEY, pack_id TEXT NOT NULL, version TEXT NOT NULL,
  content TEXT NOT NULL, state TEXT NOT NULL, created BIGINT NOT NULL, author TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS packs_state ON packs(state, pack_id);
CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY, state TEXT NOT NULL, created BIGINT NOT NULL, deadline BIGINT NOT NULL,
  finished BIGINT, cancel_at BIGINT, owner TEXT NOT NULL, idem TEXT NOT NULL, request_hash TEXT NOT NULL,
  snapshot TEXT NOT NULL, UNIQUE(owner, idem)
);
CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), target_id TEXT NOT NULL,
  snapshot TEXT NOT NULL, state TEXT NOT NULL, lease_until BIGINT NOT NULL DEFAULT 0,
  epoch INTEGER NOT NULL DEFAULT 0, started BIGINT, useful INTEGER NOT NULL DEFAULT 0,
  gaps INTEGER NOT NULL DEFAULT 0, reason TEXT, UNIQUE(run_id, target_id)
);
CREATE INDEX IF NOT EXISTS task_queue ON tasks(state, lease_until, run_id);
CREATE TABLE IF NOT EXISTS results (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
  task_id TEXT NOT NULL REFERENCES tasks(id), pack_digest TEXT NOT NULL REFERENCES packs(digest),
  target_id TEXT NOT NULL, scope_key TEXT NOT NULL, rule_id TEXT NOT NULL,
  clause TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL, verdict TEXT NOT NULL,
  reason TEXT NOT NULL, evidence TEXT, evidence_hash TEXT, review_version INTEGER NOT NULL DEFAULT 0,
  decision TEXT, expiry BIGINT, review_event TEXT,
  UNIQUE(run_id, pack_digest, scope_key, rule_id)
);
CREATE INDEX IF NOT EXISTS findings_page ON results(run_id, severity, verdict, id);
CREATE INDEX IF NOT EXISTS findings_scope ON results(run_id, scope_key, rule_id, pack_digest);
CREATE TABLE IF NOT EXISTS review_events (
  id TEXT PRIMARY KEY, result_id TEXT NOT NULL REFERENCES results(id), created BIGINT NOT NULL,
  actor TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL, expiry BIGINT, source TEXT
);
CREATE TABLE IF NOT EXISTS previews (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), owner TEXT NOT NULL,
  kind TEXT NOT NULL, expires BIGINT NOT NULL, content TEXT NOT NULL, receipt TEXT
);
CREATE TABLE IF NOT EXISTS mappings (
  id TEXT PRIMARY KEY, src_pack TEXT NOT NULL REFERENCES packs(digest), src_rule TEXT NOT NULL,
  dst_pack TEXT NOT NULL REFERENCES packs(digest), dst_rule TEXT NOT NULL,
  state TEXT NOT NULL, author TEXT NOT NULL, reason TEXT NOT NULL, revision INTEGER NOT NULL DEFAULT 1,
  UNIQUE(src_pack, src_rule, dst_pack, dst_rule)
);
CREATE TABLE IF NOT EXISTS audit_head (
  id INTEGER PRIMARY KEY, position BIGINT NOT NULL, digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
  position BIGINT PRIMARY KEY, created BIGINT NOT NULL,
  actor TEXT NOT NULL, action TEXT NOT NULL, details TEXT NOT NULL, digest TEXT NOT NULL
);
INSERT INTO audit_head(id, position, digest) VALUES(1, 0, '') ON CONFLICT DO NOTHING;
"""


def now():
    return int(datetime.now(timezone.utc).timestamp())


def uid():
    return secrets.token_hex(16)


def encode(value):
    # Serialize data consistently so signatures and digests remain stable across processes.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(encode(value).encode()).hexdigest()


class Database:
    def __init__(self, url, secret):
        self.url = url
        self.secret = secret
        self.postgres = url.startswith(("postgresql://", "postgres://"))
        if not self.postgres and not url.startswith("sqlite:///"):
            raise ValueError("unsupported database URL")

    @contextmanager
    def connect(self, write=False):
        # Commit successful units of work and roll back failures. SQLite reserves a write
        # transaction up front.
        if self.postgres:
            import psycopg
            from psycopg.rows import dict_row
            connection = psycopg.connect(self.url, row_factory=dict_row, connect_timeout=8)
        else:
            path = Path(self.url.removeprefix("sqlite:///"))
            path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(path, timeout=15)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            if write:
                connection.execute("BEGIN IMMEDIATE")
        try:
            yield Transaction(connection, self.postgres)
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self):
        if not self.postgres:
            with self.connect() as conn:
                conn.execute("PRAGMA journal_mode=WAL")
        with self.connect(write=True) as conn:
            if self.postgres:
                conn.execute("SELECT pg_advisory_xact_lock(602172)")
            for statement in SCHEMA.strip().split(";"):
                if statement.strip():
                    conn.execute(statement)

    def audit(self, transaction, actor, action, details):
        # Serialize audit writers through the chain head before signing and appending the next
        # event.
        transaction.execute("UPDATE audit_head SET position=position+1 WHERE id=1")
        head = transaction.one("SELECT position,digest FROM audit_head WHERE id=1")
        timestamp = now()
        payload = encode([head["digest"], head["position"], timestamp, actor, action, details])
        checksum = hmac.new(self.secret.encode(), payload.encode(), "sha256").hexdigest()
        transaction.execute(
            "INSERT INTO audit_events VALUES(?,?,?,?,?,?)",
            (head["position"], timestamp, actor, action, encode(details), checksum),
        )
        transaction.execute("UPDATE audit_head SET digest=? WHERE id=1", (checksum,))


class Transaction:
    def __init__(self, connection, postgres):
        self.connection = connection
        self.postgres = postgres

    def execute(self, sql, args=()):
        return self.connection.execute(sql.replace("?", "%s") if self.postgres else sql, args)

    def one(self, sql, args=()):
        row = self.execute(sql, args).fetchone()
        return dict(row) if row is not None else None

    def all(self, sql, args=()):
        return [dict(row) for row in self.execute(sql, args)]
