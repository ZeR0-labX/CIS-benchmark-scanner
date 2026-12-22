"""Shared persistence and transaction helpers for PostgreSQL and local SQLite."""

from contextlib import contextmanager
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import queue
import secrets
import sqlite3
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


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
CREATE INDEX IF NOT EXISTS runs_state_created ON runs(state, created, deadline);
CREATE INDEX IF NOT EXISTS runs_created ON runs(created DESC, id DESC);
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
CREATE INDEX IF NOT EXISTS results_task ON results(task_id);
CREATE TABLE IF NOT EXISTS review_events (
  id TEXT PRIMARY KEY, result_id TEXT NOT NULL REFERENCES results(id), created BIGINT NOT NULL,
  actor TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL, expiry BIGINT, source TEXT
);
CREATE INDEX IF NOT EXISTS review_events_result ON review_events(result_id, created DESC, id DESC);
CREATE TABLE IF NOT EXISTS previews (
  id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id), owner TEXT NOT NULL,
  kind TEXT NOT NULL, expires BIGINT NOT NULL, content TEXT NOT NULL, receipt TEXT
);
CREATE INDEX IF NOT EXISTS previews_expires ON previews(expires);
CREATE INDEX IF NOT EXISTS previews_lookup ON previews(run_id, owner, kind);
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
CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY, label TEXT NOT NULL, host_id TEXT NOT NULL,
  host TEXT NOT NULL, port INTEGER NOT NULL, username TEXT NOT NULL,
  host_key TEXT NOT NULL, auth_type TEXT NOT NULL, secret_enc TEXT NOT NULL,
  passphrase_enc TEXT, privilege_mode TEXT NOT NULL DEFAULT 'none',
  privilege_secret_enc TEXT, architecture TEXT NOT NULL, cluster_id TEXT, swarm_id TEXT,
  collector_id TEXT, products TEXT NOT NULL, created BIGINT NOT NULL, updated BIGINT NOT NULL,
  author TEXT NOT NULL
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


def _fernet(secret):
    key = base64.urlsafe_b64encode(hashlib.sha256(b"cis-asset-secret-v1:" + secret.encode()).digest())
    return Fernet(key)


def encrypt_secret(secret, plaintext):
    return _fernet(secret).encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(secret, token):
    try:
        return _fernet(secret).decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("CREDENTIAL_DECRYPT_FAILED") from exc


class Database:
    def __init__(self, url, secret, pool_size=16):
        self.url = url
        self.secret = secret
        self.postgres = url.startswith(("postgresql://", "postgres://"))
        if not self.postgres and not url.startswith("sqlite:///"):
            raise ValueError("unsupported database URL")
        self._pool = queue.LifoQueue(maxsize=max(1, pool_size)) if self.postgres else None

    def _acquire_pg(self):
        import psycopg
        from psycopg.rows import dict_row
        while True:
            try:
                connection = self._pool.get_nowait()
            except queue.Empty:
                return psycopg.connect(self.url, row_factory=dict_row, connect_timeout=8)
            if not connection.closed and not connection.broken:
                return connection
            try:
                connection.close()
            except Exception:
                pass

    def _release_pg(self, connection):
        if not connection.closed and not connection.broken:
            try:
                self._pool.put_nowait(connection)
                return
            except queue.Full:
                pass
        try:
            connection.close()
        except Exception:
            pass

    def close(self):
        if self._pool is None:
            return
        while True:
            try:
                connection = self._pool.get_nowait()
            except queue.Empty:
                break
            try:
                connection.close()
            except Exception:
                pass

    @contextmanager
    def connect(self, write=False):
        # Commit successful units of work and roll back failures. SQLite reserves a write
        # transaction up front; PostgreSQL reuses pooled connections when healthy.
        if self.postgres:
            connection = self._acquire_pg()
        else:
            path = Path(self.url.removeprefix("sqlite:///"))
            path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(path, timeout=15)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("PRAGMA synchronous=NORMAL")
            if write:
                connection.execute("BEGIN IMMEDIATE")
        reusable = self.postgres
        try:
            yield Transaction(connection, self.postgres)
            connection.commit()
        except BaseException:
            try:
                connection.rollback()
            except Exception:
                reusable = False
            raise
        finally:
            if reusable:
                self._release_pg(connection)
            else:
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
            self._migrate_assets(conn)

    def _migrate_assets(self, conn):
        if self.postgres:
            conn.execute("ALTER TABLE assets ADD COLUMN IF NOT EXISTS privilege_mode TEXT NOT NULL DEFAULT 'none'")
            conn.execute("ALTER TABLE assets ADD COLUMN IF NOT EXISTS privilege_secret_enc TEXT")
        else:
            columns = {row["name"] for row in conn.all("PRAGMA table_info(assets)")}
            if "privilege_mode" not in columns:
                conn.execute("ALTER TABLE assets ADD COLUMN privilege_mode TEXT NOT NULL DEFAULT 'none'")
            if "privilege_secret_enc" not in columns:
                conn.execute("ALTER TABLE assets ADD COLUMN privilege_secret_enc TEXT")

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
