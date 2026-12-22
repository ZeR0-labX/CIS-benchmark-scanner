"""Plan scans, manage worker leases, and turn normalized observations into persistent results."""

from concurrent.futures import ThreadPoolExecutor
import json
import logging
import re
import threading
import time

from .db import digest, encode, now, uid
from .packs import SEVERITIES, expand
from .targets import SSHCollector, TransportFailure, compatibility_check, demo_observation, inventory


TERMINAL = {"completed", "partial", "failed", "canceled"}
GAPS = {"not_evaluated", "collection_error", "not_executed"}
LOG = logging.getLogger(__name__)
SAFE_FIELDS = {
    "object_key", "mode", "uid", "gid", "owner", "group", "type",
    "matching_loaded_rule", "mount_exists", "options", "fstype", "package_states",
    "package_policy_satisfied", "component", "flag_present", "flag_value", "config_source",
    "key", "context_id", "effective_value", "UnitFileState", "ActiveState",
    "check", "compliant", "non_compliant_count", "total_checked", "detail",
    "command", "output",
}
SAFE_TEXT = re.compile(r"[A-Za-z0-9_.:,\[\]-]{0,160}")
SECRET = re.compile(r"pass(?:word|phrase)|secret|token=|bearer|AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]{10}", re.I)
LINK_FAILURES = {
    "SSH_UNREACHABLE", "SSH_HANDSHAKE_FAILED", "HOST_KEY_CHANGED", "HOST_KEY_UNKNOWN",
    "SSH_AUTH_FAILED", "BASTION_FORWARD_DENIED", "CREDENTIAL_UNAVAILABLE",
}


def project_value(value, depth=0):
    # Apply a second evidence allowlist before persisting values received from a target.
    if depth > 2:
        raise ValueError("evidence nesting")
    if value is None or type(value) in {int, bool}:
        return value
    if isinstance(value, str) and SAFE_TEXT.fullmatch(value) and not SECRET.search(value):
        return value
    if value == "permitemptypasswords":
        return value
    if isinstance(value, list) and len(value) <= 150:
        return [project_value(item, depth + 1) for item in value]
    if isinstance(value, dict) and len(value) <= 40:
        return {project_value(k, depth + 1): project_value(v, depth + 1) for k, v in value.items()}
    raise ValueError("evidence rejected")


def assertion_ok(actual, operator, wanted):
    tokens = {x.strip() for x in actual.split(",") if x.strip()} if isinstance(actual, str) else set()
    if operator == "equals":
        return type(actual) is type(wanted) and actual == wanted
    if operator == "mode_subset":
        return int(actual, 8) & ~int(wanted, 8) == 0
    if operator == "in":
        return actual in wanted
    if operator == "contains":
        return isinstance(actual, list) and wanted in actual
    if operator == "flag_absent":
        return actual is None
    if operator == "csv_contains":
        return wanted in tokens
    if operator == "present_and_csv_excludes":
        return bool(tokens) and wanted not in tokens
    if operator == "absent_or_csv_excludes":
        return wanted not in tokens
    if operator == "absent_or_equals":
        return actual is None or actual == wanted
    if operator == "number_in_range":
        return type(actual) is int and wanted[0] <= actual <= wanted[1]
    if operator == "number_at_most":
        return type(actual) is int and actual <= wanted
    raise ValueError("unknown assertion")


def _sanitize_command_text(value):
    if not isinstance(value, str):
        raise ValueError("evidence rejected")
    cleaned = "".join(ch for ch in value if ch in {"\n", "\t"} or ord(ch) >= 32)[:1600]
    if SECRET.search(cleaned):
        cleaned = SECRET.sub("[REDACTED]", cleaned)
    return cleaned


def _project_rows(observation, visible):
    rows = []
    for record in observation.get("observed") or []:
        if not isinstance(record, dict):
            continue
        row = {}
        for key, value in record.items():
            if key not in visible:
                continue
            if key in {"command", "output"}:
                row[key] = _sanitize_command_text(value)
            else:
                row[key] = project_value(value)
        if row:
            rows.append(row)
    return rows


def assess(probe, observation):
    # Keep missing evidence, proven absence, and assertion failure distinct in the reported
    # verdict.
    status = observation["status"]
    if status == "not_applicable":
        meta = _project_rows(observation, {"command", "output", "check", "detail"}) or None
        return "not_applicable", "APPLICABILITY_CONDITION_FALSE", meta
    if status == "proven_absent":
        meta = _project_rows(observation, {"command", "output", "check", "detail"}) or None
        return probe["if_proven_absent"], "OBJECT_PROVEN_ABSENT", meta
    if status != "ok":
        reason = observation.get("reason")
        if not isinstance(reason, str) or not re.fullmatch(r"[A-Z_]{1,60}", reason):
            reason = "COLLECTION_ERROR"
        meta = _project_rows(observation, {"command", "output", "check", "detail"}) or None
        return "collection_error", reason, meta
    try:
        checks = probe["assert"]["all"]
        expected_fields = {check["field"] for check in checks}
        visible = (set(probe["evidence_fields"]) | expected_fields | {"command", "output"}) & SAFE_FIELDS
        rows = _project_rows(observation, visible)
        if not rows or any(expected_fields - record.keys() for record in rows):
            return "collection_error", "REQUIRED_EVIDENCE_MISSING", None
        passed = all(assertion_ok(row[a["field"]], a["op"], a["value"]) for row in rows for a in checks)
        return ("pass", "ASSERTIONS_PASSED", rows) if passed else ("fail", "ASSERTION_FAILED", rows)
    except (AttributeError, ValueError, TypeError, KeyError, IndexError):
        return "collection_error", "EVIDENCE_INVALID_OR_REDACTED", None


def scope_key(asset, rule, product):
    scope = rule["scope"]
    if scope == "swarm":
        return encode(["v1", product, "swarm", asset.get("swarm_id") or asset.get("host_id", asset["id"])])
    if scope in {"cluster_or_control_plane", "cluster_or_resource"}:
        return encode(["v1", product, "cluster", asset.get("cluster_id") or asset.get("host_id", asset["id"])])
    if product == "docker":
        return encode(["v1", product, "daemon", asset.get("host_id", asset["id"]), asset["id"]])
    return encode(["v1", product, "host", asset["id"]])


def make_plan(db, config, payload):
    # Expand active profiles and deduplicate shared scopes before freezing the target and
    # severity selections.
    target_ids = payload.get("targets", [])
    selections = payload.get("packs", [])
    compatibility_mode = payload.get("compatibility_mode", "strict")
    if compatibility_mode not in {"strict", "compatible"}:
        raise ValueError("COMPATIBILITY_MODE_INVALID")
    if (not isinstance(target_ids, list) or not all(isinstance(x, str) for x in target_ids)
            or not 1 <= len(target_ids) <= 100
            or len(set(target_ids)) != len(target_ids) or not isinstance(selections, list)
            or not 1 <= len(selections) <= 8):
        raise ValueError("TARGETS_AND_PACKS_REQUIRED")
    assets = inventory(config, db=db)
    if any(t not in assets for t in target_ids):
        raise ValueError("TARGET_NOT_REGISTERED")
    matrix = []
    jobs = {}
    used = set()
    assigned = set()
    policy = config.get("severity_file")
    overrides = json.loads(policy.read_text(encoding="utf-8-sig")) if policy and policy.is_file() else {}
    if (not isinstance(overrides, dict) or
            any(not isinstance(v, str) or v not in SEVERITIES for v in overrides.values())):
        raise ValueError("SEVERITY_POLICY_INVALID")
    severity_digest = digest(overrides)
    with db.connect() as conn:
        for selection in selections:
            if not isinstance(selection, dict):
                raise ValueError("PACK_SELECTION_INVALID")
            key, profiles = selection.get("digest"), selection.get("profiles", [])
            if (not isinstance(key, str) or key in used or not isinstance(profiles, list)
                    or not profiles or any(not isinstance(p, str) for p in profiles)):
                raise ValueError("PACK_SELECTION_INVALID")
            used.add(key)
            record = conn.one("SELECT content FROM packs WHERE digest=? AND state='active'", (key,))
            if not record:
                raise ValueError("PACK_NOT_ACTIVE")
            content = json.loads(record["content"])
            chosen = expand(content["profiles"], profiles)
            manifest = content["manifest"]
            for target_id in target_ids:
                asset = assets[target_id]
                error, warning = compatibility_check(
                    asset, manifest, [content["profiles"][profile] for profile in profiles], mode=compatibility_mode,
                )
                matrix.append({"pack": manifest["id"], "target": target_id, "compatible": not error,
                               "reason": error, "warning": warning, "compatibility_mode": compatibility_mode,
                               "selected_rules": len(chosen) if not error else 0,
                               "severity_policy_digest": severity_digest})
                if error:
                    continue
                for cid in manifest["rules_order"]:
                    if cid not in chosen:
                        continue
                    rule = content["rules"][cid]
                    scope = scope_key(asset, rule, manifest["product"])
                    dedup = (key, cid, scope)
                    if dedup in assigned:
                        continue
                    assigned.add(dedup)
                    job = jobs.setdefault(target_id, {"identity": digest(asset),
                                                      "host": asset.get("host_id", target_id), "checks": []})
                    job["checks"].append([key, cid, scope, overrides.get(rule["id"], rule["severity"] or "unrated")])
    return matrix, jobs


def create_run(db, config, payload, actor, key):
    # Bind the idempotency key to the request digest so a retry returns the original scan.
    if not key or len(key) > 100:
        raise ValueError("IDEMPOTENCY_KEY_REQUIRED")
    request_hash = digest(payload)
    with db.connect() as conn:
        existing = conn.one("SELECT id,request_hash FROM runs WHERE owner=? AND idem=?", (actor, key))
    if existing:
        if request_hash != existing["request_hash"]:
            raise ValueError("IDEMPOTENCY_MISMATCH")
        return existing["id"]
    matrix, jobs = make_plan(db, config, payload)
    if not jobs:
        raise ValueError("NO_COMPATIBLE_TARGETS")
    run, created = uid(), now()
    with db.connect(write=True) as conn:
        for pack in sorted({check[0] for job in jobs.values() for check in job["checks"]}):
            sql = "SELECT digest FROM packs WHERE digest=? AND state='active'" + (" FOR SHARE" if conn.postgres else "")
            if not conn.one(sql, (pack,)):
                raise ValueError("PACK_NOT_ACTIVE")
        inserted = conn.execute(
            """INSERT INTO runs(id,state,created,deadline,finished,owner,idem,request_hash,snapshot)
               VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(owner,idem) DO NOTHING""",
            (run, "queued", created, created + 7200, None, actor, key, request_hash,
             encode({"request": payload, "preflight": matrix, "rule_count": sum(len(j["checks"]) for j in jobs.values())})),
        ).rowcount
        if not inserted:
            active = conn.one("SELECT id,request_hash FROM runs WHERE owner=? AND idem=?", (actor, key))
            if active["request_hash"] != request_hash:
                raise ValueError("IDEMPOTENCY_MISMATCH")
            return active["id"]
        for target_id, snapshot in jobs.items():
            conn.execute("INSERT INTO tasks(id,run_id,target_id,snapshot,state) VALUES(?,?,?,?,?)",
                         (uid(), run, target_id, encode(snapshot), "queued"))
        db.audit(conn, actor, "scan.create", {"scan": run, "targets": sorted(jobs)})
    return run


def settle(conn, run_id):
    # Derive the final run state from useful results, coverage gaps, and preflight exclusions.
    if conn.execute("UPDATE runs SET state=state WHERE id=? AND state IN ('queued','running')",
                    (run_id,)).rowcount != 1:
        return
    active = conn.one("SELECT 1 AS pending FROM tasks WHERE run_id=? AND state IN ('queued','running') LIMIT 1", (run_id,))
    if active:
        return
    states = conn.one(
        "SELECT COALESCE(SUM(useful),0) AS useful,COALESCE(SUM(gaps),0) AS gaps FROM tasks WHERE run_id=?", (run_id,),
    )
    run = conn.one("SELECT snapshot FROM runs WHERE id=?", (run_id,))
    pairs = json.loads(run["snapshot"])["preflight"]
    selected = {row["target"] for row in pairs if row["compatible"]}
    skipped = any(not row["compatible"] and (
        row["target"] not in selected or row["reason"] != "PRODUCT_MISMATCH") for row in pairs)
    gaps = states["gaps"] or skipped
    state = ("partial" if states["useful"] else "failed") if gaps else "completed"
    conn.execute("UPDATE runs SET state=?,finished=? WHERE id=?", (state, now(), run_id))


def claim(db):
    # Serialize claims and increment the lease epoch so a recovered task can reject stale
    # workers.
    timestamp = now()
    with db.connect(write=True) as conn:
        if conn.postgres:
            conn.execute("SELECT pg_advisory_xact_lock(602173)")
        abandoned = conn.all("SELECT id FROM runs WHERE state='canceling' AND cancel_at<=? LIMIT 30",
                             (timestamp - 30,))
        for run in abandoned:
            rid = run["id"]
            if conn.execute("UPDATE runs SET state='canceled',finished=? WHERE id=? AND state='canceling'",
                            (timestamp, rid)).rowcount:
                conn.execute("UPDATE tasks SET state='canceled',reason='RUN_CANCELED' WHERE run_id=? AND state='running'",
                             (rid,))
        overdue = conn.all(
            """SELECT id FROM runs WHERE (state='queued' AND created<?)
               OR (state='running' AND deadline<=?) ORDER BY id LIMIT 30""",
            (timestamp - 1800, timestamp),
        )
        for run in overdue:
            rid = run["id"]
            if conn.execute("UPDATE runs SET state=state WHERE id=? AND state IN ('queued','running')", (rid,)).rowcount:
                unfinished = conn.all("SELECT id FROM tasks WHERE run_id=? AND state IN ('queued','running')", (rid,))
                for task in unfinished:
                    useful = conn.one(
                        """SELECT COUNT(*) AS n FROM results WHERE task_id=?
                           AND verdict NOT IN ('not_evaluated','collection_error','not_executed')""", (task["id"],),
                    )["n"]
                    conn.execute("UPDATE tasks SET state='failed',reason='DEADLINE_EXCEEDED',useful=?,gaps=1 WHERE id=?",
                                 (useful, task["id"]))
                settle(conn, rid)
        candidates = conn.all(
            """SELECT t.*, r.deadline FROM tasks t JOIN runs r ON r.id=t.run_id
               WHERE r.state IN ('queued','running') AND r.deadline>?
                 AND (t.state='queued' OR (t.state='running' AND t.lease_until<?))
               ORDER BY r.created,t.id LIMIT 100""", (timestamp, timestamp),
        )
        busy = {json.loads(row["snapshot"])["host"] for row in conn.all(
            "SELECT snapshot FROM tasks WHERE state='running' AND lease_until>=?", (timestamp,))}
        for selected in candidates:
            if json.loads(selected["snapshot"])["host"] in busy:
                continue
            if conn.execute("UPDATE runs SET state='running' WHERE id=? AND state IN ('queued','running')",
                            (selected["run_id"],)).rowcount != 1:
                continue
            ready = conn.execute(
                """UPDATE tasks SET state='running',lease_until=?,epoch=epoch+1,started=COALESCE(started,?)
                   WHERE id=? AND (state='queued' OR (state='running' AND lease_until<?))""",
                (timestamp + 30, timestamp, selected["id"], timestamp),
            ).rowcount
            if ready:
                return conn.one("SELECT * FROM tasks WHERE id=?", (selected["id"],))
    return None


def cancel(db, run_id, actor):
    # Close the write gate immediately and keep committed results available while workers
    # acknowledge cancellation.
    with db.connect(write=True) as conn:
        changed = conn.execute(
            "UPDATE runs SET state='canceling',cancel_at=? WHERE id=? AND state IN ('queued','running')", (now(), run_id),
        ).rowcount
        if changed:
            conn.execute("UPDATE tasks SET state='canceled',reason='RUN_CANCELED' WHERE run_id=? AND state='queued'",
                         (run_id,))
            settle_cancel(conn, run_id)
            db.audit(conn, actor, "scan.cancel", {"scan": run_id})
        return conn.one("SELECT state FROM runs WHERE id=?", (run_id,))


def settle_cancel(conn, run_id):
    if not conn.one("SELECT id FROM tasks WHERE run_id=? AND state='running' LIMIT 1", (run_id,)):
        conn.execute("UPDATE runs SET state='canceled',finished=? WHERE id=? AND state='canceling'", (now(), run_id))


def acknowledge_cancel(db, task):
    with db.connect(write=True) as conn:
        if conn.execute("UPDATE runs SET state=state WHERE id=? AND state='canceling'", (task["run_id"],)).rowcount:
            conn.execute("""UPDATE tasks SET state='canceled',reason='RUN_CANCELED'
                         WHERE id=? AND state='running' AND epoch=?""", (task["id"], task["epoch"]))
            settle_cancel(conn, task["run_id"])


class WorkLease:
    def __init__(self, db, task, stop_event=None):
        self.db, self.task = db, task
        self.stop_event = stop_event
        self.deadline = task["started"] + 1200
        self.code = None
        self.finished = threading.Event()
        self.heartbeat = threading.Thread(target=self.keep_alive, daemon=True)

    def __enter__(self):
        self.renew()
        self.heartbeat.start()
        return self

    def __exit__(self, *_):
        self.finished.set()
        self.heartbeat.join(timeout=1)

    def keep_alive(self):
        # Renew independently of probe execution so slow SSH setup does not alone invalidate
        # the lease.
        while not self.finished.wait(4):
            try:
                if self.stopped():
                    return
                self.renew()
            except Exception as exc:
                LOG.warning("lease renewal unavailable: %s", type(exc).__name__)

    def shutting_down(self):
        return self.stop_event is not None and self.stop_event.is_set()

    def stopped(self):
        if self.shutting_down():
            return True
        if self.code is None and now() >= self.deadline:
            self.code = "DEADLINE_EXCEEDED"
        return self.code is not None

    def renew(self):
        if self.stopped():
            return
        with self.db.connect(write=True) as conn:
            run = conn.one("SELECT state,deadline FROM runs WHERE id=?", (self.task["run_id"],))
            if run["state"] != "running" or run["deadline"] <= now():
                self.code = "RUN_CANCELED" if run["state"] in {"canceling", "canceled"} else "DEADLINE_EXCEEDED"
                return
            renewed = conn.execute(
                """UPDATE tasks SET lease_until=? WHERE id=? AND epoch=? AND state='running' AND lease_until>=?""",
                (now() + 30, self.task["id"], self.task["epoch"], now()),
            ).rowcount
            if not renewed:
                self.code = "STALE_LEASE"

    def lock(self, conn):
        # Check the run state and lease epoch in the same transaction that publishes the
        # result.
        if conn.execute("UPDATE runs SET state=state WHERE id=? AND state='running' AND deadline>?",
                        (self.task["run_id"], now())).rowcount != 1:
            return False
        return conn.execute(
            """UPDATE tasks SET lease_until=lease_until WHERE id=? AND state='running' AND epoch=? AND lease_until>=?""",
            (self.task["id"], self.task["epoch"], now()),
        ).rowcount == 1


def collect(collector, lease, rule, demo, target_error):
    impl = rule["implementation"]
    if impl["state"] == "manual":
        return "manual", "CIS_MANUAL", None
    if impl["state"] == "pending_adapter":
        return "not_evaluated", "ADAPTER_NOT_DEFINED", None
    if target_error:
        return "collection_error", target_error, None
    probe = impl["probe"]
    if demo:
        return assess(probe, demo_observation(probe))
    for retry in range(3):
        try:
            return assess(probe, collector.request(probe, lease.stopped))
        except TransportFailure as exc:
            if not exc.retry or retry == 2:
                return "collection_error", str(exc), None
            collector.disconnect()
            if lease.stopped():
                return "collection_error", lease.code, None
            time.sleep(0.25 * (2 ** retry))
    raise AssertionError("unreachable")


def run_task(db, config, task, stop_event=None):
    try:
        with WorkLease(db, task, stop_event=stop_event) as lease:
            execute_task(db, config, task, lease)
    finally:
        acknowledge_cancel(db, task)


def _flush_results(db, task, lease, pending):
    if not pending:
        return True
    with db.connect(write=True) as conn:
        if not lease.lock(conn):
            LOG.info("stale result publication run=%s task=%s epoch=%s", task["run_id"], task["id"], task["epoch"])
            return False
        for params in pending:
            conn.execute(
                """INSERT INTO results(id,run_id,task_id,pack_digest,target_id,scope_key,rule_id,clause,title,severity,
                   verdict,reason,evidence,evidence_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(run_id,pack_digest,scope_key,rule_id) DO NOTHING""",
                params,
            )
    pending.clear()
    return True


def execute_task(db, config, task, lease):
    # Resume only missing checks and persist the frozen severity, verdict, and projected
    # evidence in small lease-fenced batches.
    snapshot = json.loads(task["snapshot"])
    errors = None
    try:
        assets = inventory(config, db=db)
        asset = assets.get(task["target_id"])
        if not asset or snapshot["identity"] != digest(asset):
            errors = "ASSET_ENROLLMENT_CHANGED"
    except (OSError, ValueError, KeyError, TypeError):
        asset, errors = None, "INVENTORY_UNAVAILABLE"
    demo = asset is not None and asset["mode"] == "demo"
    with db.connect() as conn:
        data = {key: json.loads(conn.one("SELECT content FROM packs WHERE digest=?", (key,))["content"])
                for key in {c[0] for c in snapshot["checks"]}}
        existing = {(r["pack_digest"], r["clause"], r["scope_key"]) for r in
                    conn.all("SELECT pack_digest,clause,scope_key FROM results WHERE task_id=?", (task["id"],))}
    pending = []
    last_flush = time.monotonic()
    with SSHCollector(asset, config["credentials"], secret_key=db.secret) as collector:
        for key, cid, scope, severity in snapshot["checks"]:
            if (key, cid, scope) in existing:
                continue
            if lease.stopped():
                break
            rule = data[key]["rules"][cid]
            verdict, reason, evidence = collect(collector, lease, rule, demo, errors)
            if reason in LINK_FAILURES:
                errors = reason
            if lease.stopped():
                break
            pending.append((
                uid(), task["run_id"], task["id"], key, task["target_id"], scope, rule["id"], cid, rule["title"],
                severity, verdict, reason, encode(evidence) if evidence is not None else None,
                digest(evidence) if evidence is not None else None,
            ))
            if len(pending) >= 16 or time.monotonic() - last_flush >= 1.0:
                if not _flush_results(db, task, lease, pending):
                    return
                last_flush = time.monotonic()
    if pending and not lease.code:
        if not _flush_results(db, task, lease, pending):
            return
    if lease.shutting_down() and not lease.code:
        # Release the lease immediately so another worker can resume remaining checks without
        # waiting for the 30s lease timeout.
        with db.connect(write=True) as conn:
            conn.execute("UPDATE tasks SET lease_until=0 WHERE id=? AND state='running' AND epoch=?",
                         (task["id"], task["epoch"]))
        return
    with db.connect(write=True) as conn:
        if not lease.lock(conn):
            return
        grouped = conn.all("SELECT verdict,COUNT(*) AS n FROM results WHERE task_id=? GROUP BY verdict", (task["id"],))
        total = sum(g["n"] for g in grouped)
        useful = sum(g["n"] for g in grouped if g["verdict"] not in GAPS)
        gaps = len(snapshot["checks"]) - useful
        reason = lease.code or ("RESULTS_INCOMPLETE" if total < len(snapshot["checks"]) else None)
        conn.execute("UPDATE tasks SET state=?,useful=?,gaps=?,reason=? WHERE id=?",
                     ("failed" if not useful and gaps else "done", useful, gaps, reason, task["id"]))
        settle(conn, task["run_id"])


def worker_loop(db, config, stop=None):
    # Keep a bounded pool of concurrent target tasks and continue polling when the queue is
    # empty.
    stop = stop or threading.Event()
    workers = max(1, min(16, config["workers"]))
    try:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="scanner-task") as pool:
            active = set()
            while not stop.is_set():
                for future in list(active):
                    if future.done():
                        active.remove(future)
                        try:
                            future.result()
                        except Exception as exc:
                            # Error classes only, to keep connection and evidence details out of logs.
                            LOG.error("scan task aborted: %s", type(exc).__name__)
                if len(active) < workers:
                    try:
                        task = claim(db)
                    except Exception as exc:
                        LOG.error("queue claim failed: %s", type(exc).__name__)
                        stop.wait(2)
                        continue
                    if task:
                        active.add(pool.submit(run_task, db, config, task, stop))
                        continue
                stop.wait(0.4)
    finally:
        db.close()
