"""Flask application factory and HTTP boundary for scans, rule packs, and review actions."""

from functools import lru_cache, wraps
from datetime import timedelta
from io import BytesIO
import json
from pathlib import Path
import re
import secrets
from urllib.parse import urlsplit

from flask import Flask, Response, g, jsonify, request, send_file, session
from werkzeug.security import check_password_hash, generate_password_hash

from .db import Database, digest, encode, now, uid
from .packs import SEVERITIES, import_pack
from .reviews import (
    ReviewError, apply_preview, approve_risk, batch_preview, commit_review, effective,
    export_xlsx, import_preview, inheritance_preview, receipt_xlsx, review_input, version_stamp,
)
from .scans import TERMINAL, cancel, create_run, make_plan
from .settings import settings
from .targets import (
    TransportFailure, asset_view, cleanup_target, delete_asset, inventory, probe_host_key,
    test_ssh_connection, upsert_asset,
)


XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
RANK = "CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 WHEN 'info' THEN 5 ELSE 6 END"
VERDICTS = {"pass", "fail", "manual", "not_applicable", "collection_error", "not_evaluated", "not_executed"}
SCANNER_ROLES = {"admin", "operator"}
MAINTAINER = {"admin", "maintainer"}
APPROVER = {"admin", "approver"}
REVIEWER = {"admin", "auditor"}
REVIEW_STATUS = {None, "confirmed", "false_positive", "risk_request", "risk_accepted",
                 "risk_rejected", "risk_expired", "risk_inactive", "manual_pass", "manual_fail", "manual_na"}
RESULT_LIST_COLUMNS = (
    "id,run_id,task_id,pack_digest,target_id,scope_key,rule_id,clause,title,severity,"
    "verdict,reason,review_version,decision,expiry,review_event"
)
DUMMY_PASSWORD_HASH = generate_password_hash("dummy-password-for-timing-equalization", method="pbkdf2:sha256:600000")


def create_app(config=None):
    # Configure shared session security and register the API and browser routes.
    config = config or settings()
    if len(config["key"]) < 32:
        raise RuntimeError("CIS_SECRET_KEY must have at least 32 characters")
    app = Flask(__name__, static_folder="static", static_url_path="/static")
    app.config.update(SECRET_KEY=config["key"], SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      SESSION_COOKIE_SECURE=config["secure_cookie"], MAX_CONTENT_LENGTH=26_000_000,
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=8))
    db = Database(config["db"], config["key"])

    @lru_cache(maxsize=32)
    def cached_pack_content(checksum):
        # Rule pack content is immutable for a given SHA-256 digest.
        with db.connect() as conn:
            row = conn.one("SELECT content FROM packs WHERE digest=?", (checksum,))
        return json.loads(row["content"]) if row else None

    def user_required(roles=None):
        def wrap(function):
            @wraps(function)
            def guarded(*args, **kwargs):
                # Reload account roles for each request and require a CSRF token for
                # authenticated mutations.
                username = session.get("user")
                if not username:
                    raise ReviewError("AUTH_REQUIRED", 401)
                with db.connect() as conn:
                    account = conn.one("SELECT username,roles FROM accounts WHERE username=?", (username,))
                if not account:
                    session.clear()
                    raise ReviewError("AUTH_REQUIRED", 401)
                g.user = username
                g.roles = set(json.loads(account["roles"]))
                if roles and not g.roles & roles:
                    raise ReviewError("ROLE_FORBIDDEN", 403)
                if request.method in {"POST", "PATCH", "DELETE"} and not secrets.compare_digest(
                    str(session.get("csrf", "")), request.headers.get("X-CSRF-Token", "!"),
                ):
                    raise ReviewError("CSRF_INVALID", 403)
                return function(*args, **kwargs)
            return guarded
        return wrap

    def json_body():
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            raise ReviewError("JSON_OBJECT_REQUIRED")
        return body

    def increase_rate(subject, seconds):
        # Use a database-backed window so the limit is shared across web processes.
        timestamp = now()
        threshold = timestamp - seconds
        with db.connect(write=True) as conn:
            conn.execute(
                """INSERT INTO login_limits VALUES(?,1,?) ON CONFLICT(subject) DO UPDATE SET
                   attempts=CASE WHEN login_limits.window_start<? THEN 1 ELSE login_limits.attempts+1 END,
                   window_start=CASE WHEN login_limits.window_start<? THEN excluded.window_start ELSE login_limits.window_start END""",
                (subject, timestamp, threshold, threshold),
            )
            return conn.one("SELECT attempts FROM login_limits WHERE subject=?", (subject,))["attempts"]

    def file_body(extension, limit):
        if increase_rate(f"upload:{g.user}:{extension}", 60) > 10:
            raise ReviewError("UPLOAD_RATE_LIMIT", 429)
        file = request.files.get("file")
        if not file or Path(file.filename).suffix.lower() != extension:
            raise ReviewError("UPLOAD_EXTENSION_INVALID")
        data = file.stream.read(limit + 1)
        if len(data) > limit:
            raise ReviewError("UPLOAD_FILE_LIMIT", 413)
        return data

    @app.errorhandler(ReviewError)
    def review_error(exc):
        return jsonify(error=str(exc)), exc.status

    @app.errorhandler(ValueError)
    def invalid(exc):
        code = str(exc)
        status = 409 if code in {"IDEMPOTENCY_MISMATCH", "ASSET_ALREADY_EXISTS", "ASSET_MANAGED_BY_FILE"} else (
            404 if code in {"ASSET_NOT_FOUND"} else 422)
        return jsonify(error=code if re.fullmatch(r"[A-Z0-9_]{2,95}", code) else "INVALID_REQUEST"), status

    @app.errorhandler(413)
    def too_large(_):
        return jsonify(error="UPLOAD_FILE_LIMIT"), 413

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index():
        return app.send_static_file("index.html")

    @app.get("/healthz")
    def health():
        try:
            with db.connect() as conn:
                conn.one("SELECT COUNT(*) AS n FROM accounts")
        except Exception:
            return jsonify(status="not_ready"), 503
        return jsonify(status="ready")

    @app.post("/api/v1/login")
    def login():
        origin = request.headers.get("Origin")
        if origin and urlsplit(origin).netloc != request.host:
            raise ReviewError("ORIGIN_FORBIDDEN", 403)
        payload = json_body()
        username, password = payload.get("username"), payload.get("password")
        if (not isinstance(username, str) or not 1 <= len(username) <= 64
                or not isinstance(password, str) or not 1 <= len(password) <= 512):
            raise ReviewError("INVALID_CREDENTIALS", 401)
        subject = "ip:" + (request.remote_addr or "unknown")
        rate = increase_rate(subject, 300)
        if rate > 25:
            raise ReviewError("LOGIN_RATE_LIMIT", 429)
        with db.connect() as conn:
            user = conn.one("SELECT * FROM accounts WHERE username=?", (username,))
        # Always run PBKDF2 verification to prevent username-enumeration timing side-channels.
        password_ok = check_password_hash(user["password"] if user else DUMMY_PASSWORD_HASH, password)
        if not user or not password_ok:
            with db.connect(write=True) as conn:
                db.audit(conn, "anonymous", "login.failed", {"subject": digest(subject)})
            raise ReviewError("INVALID_CREDENTIALS", 401)
        session.clear()
        session["user"] = username
        session["csrf"] = secrets.token_urlsafe(32)
        session.permanent = True
        return jsonify(user=username, roles=json.loads(user["roles"]), csrf=session["csrf"])

    @app.get("/api/v1/session")
    @user_required()
    def current_session():
        return jsonify(user=g.user, roles=sorted(g.roles), csrf=session["csrf"], demo=config["demo"])

    @app.post("/api/v1/logout")
    @user_required()
    def logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/api/v1/assets")
    @user_required()
    def assets():
        return jsonify([asset_view(a) for a in inventory(config, db=db).values()])

    @app.post("/api/v1/assets")
    @user_required(SCANNER_ROLES)
    def create_asset():
        return jsonify(upsert_asset(db, config, json_body(), g.user)), 201

    @app.patch("/api/v1/assets/<asset_id>")
    @user_required(SCANNER_ROLES)
    def update_asset(asset_id):
        return jsonify(upsert_asset(db, config, json_body(), g.user, existing_id=asset_id))

    @app.delete("/api/v1/assets/<asset_id>")
    @user_required(SCANNER_ROLES)
    def remove_asset(asset_id):
        if not delete_asset(db, asset_id, g.user):
            raise ReviewError("ASSET_NOT_FOUND", 404)
        return jsonify(ok=True)

    @app.post("/api/v1/assets/probe-host-key")
    @user_required(SCANNER_ROLES)
    def asset_probe_host_key():
        if increase_rate(f"probe:{g.user}", 60) > 20:
            raise ReviewError("PROBE_RATE_LIMIT", 429)
        body = json_body()
        return jsonify(probe_host_key(body.get("host"), body.get("port", 22)))

    @app.post("/api/v1/assets/<asset_id>/test")
    @user_required(SCANNER_ROLES)
    def asset_test(asset_id):
        if increase_rate(f"test:{g.user}", 60) > 20:
            raise ReviewError("PROBE_RATE_LIMIT", 429)
        target = inventory(config, db=db).get(asset_id)
        if not target:
            raise ReviewError("ASSET_NOT_FOUND", 404)
        if target["mode"] != "ssh":
            return jsonify(ok=True, mode=target["mode"])
        try:
            return jsonify(test_ssh_connection(target, config["credentials"], secret_key=db.secret))
        except TransportFailure as exc:
            raise ReviewError(str(exc), 422) from exc

    @app.post("/api/v1/assets/<asset_id>/cleanup")
    @user_required(SCANNER_ROLES)
    def asset_cleanup(asset_id):
        if increase_rate(f"cleanup:{g.user}", 60) > 10:
            raise ReviewError("PROBE_RATE_LIMIT", 429)
        target = inventory(config, db=db).get(asset_id)
        if not target:
            raise ReviewError("ASSET_NOT_FOUND", 404)
        if target["mode"] != "ssh":
            raise ReviewError("CLEANUP_UNSUPPORTED_FOR_DEMO")
        try:
            result = cleanup_target(target, config["credentials"], secret_key=db.secret)
        except TransportFailure as exc:
            raise ReviewError(str(exc), 422) from exc
        with db.connect(write=True) as conn:
            db.audit(conn, g.user, "asset.cleanup", {"asset": asset_id, "removed": result["removed"]})
        return jsonify(result)

    def _target_versions_label(manifest):
        product = manifest.get("product")
        compat = manifest.get("compatibility") or {}
        if product == "docker":
            min_ver = str(compat.get("engine_version_minimum_document") or "26.1")
            if min_ver == "18.09":
                return "适用 Docker ≥ 18.09（兼容模式可扫 18.03 等旧版）"
            return f"适用 Docker ≥ {min_ver}（兼容模式可扫更低版本）"
        if product == "kubernetes":
            minors = compat.get("minor_versions") or []
            return "适用 Kubernetes " + (" / ".join(minors) if minors else "集群")
        if product == "ubuntu":
            return "适用 Ubuntu 22.04 LTS (x86_64)"
        return ""

    @app.get("/api/v1/rule-packs")
    @user_required()
    def packs():
        with db.connect() as conn:
            rows = conn.all("SELECT digest,state,author FROM packs ORDER BY pack_id,created DESC")
        output = []
        for row in rows:
            content = cached_pack_content(row["digest"])
            if not content:
                continue
            m = content["manifest"]
            output.append(dict(row, id=m["id"], product=m["product"], title=m["target"], version=m["benchmark_version"],
                               compatibility=m.get("compatibility", {}), target_versions=_target_versions_label(m),
                               counts=m["rule_counts"], profiles=list(content["profiles"].values())))
        return jsonify(output)

    @app.post("/api/v1/rule-packs/import")
    @user_required(MAINTAINER)
    def upload():
        return jsonify(import_pack(db, g.user, file_body(".zip", 25_000_000), config)), 201

    def set_pack_state(checksum, desired):
        # Require a separate publisher and use the original state as an optimistic concurrency
        # guard.
        with db.connect(write=True) as conn:
            row = conn.one("SELECT state,author FROM packs WHERE digest=?", (checksum,))
            if not row:
                raise ReviewError("PACK_NOT_FOUND", 404)
            if desired == "active" and row["author"] == g.user:
                raise ReviewError("SELF_APPROVAL_FORBIDDEN", 403)
            if row["state"] != desired:
                if conn.execute("UPDATE packs SET state=? WHERE digest=? AND state=?",
                                (desired, checksum, row["state"])).rowcount != 1:
                    raise ReviewError("PACK_STATE_CONFLICT", 409)
                db.audit(conn, g.user, "pack." + desired, {"digest": checksum})
        return jsonify(state=desired)

    @app.post("/api/v1/rule-packs/<checksum>/publish")
    @user_required(APPROVER)
    def publish(checksum):
        return set_pack_state(checksum, "active")

    @app.post("/api/v1/rule-packs/<checksum>/disable")
    @user_required(APPROVER)
    def disable(checksum):
        return set_pack_state(checksum, "disabled")

    @app.delete("/api/v1/rule-packs/<checksum>")
    @user_required(MAINTAINER)
    def delete_pack(checksum):
        force = request.args.get("force") in {"1", "true", "yes"}
        with db.connect(write=True) as conn:
            row = conn.one("SELECT pack_id,state FROM packs WHERE digest=?", (checksum,))
            if not row:
                raise ReviewError("PACK_NOT_FOUND", 404)
            if row["state"] == "active":
                raise ReviewError("PACK_ACTIVE_DELETE_FORBIDDEN", 409)
            in_results = conn.one("SELECT 1 AS hit FROM results WHERE pack_digest=? LIMIT 1", (checksum,))
            in_mappings = conn.one("SELECT 1 AS hit FROM mappings WHERE src_pack=? OR dst_pack=? LIMIT 1", (checksum, checksum))
            if (in_results or in_mappings) and not force:
                raise ReviewError("PACK_IN_USE", 409)
            if in_results:
                conn.execute("DELETE FROM review_events WHERE result_id IN (SELECT id FROM results WHERE pack_digest=?)", (checksum,))
                conn.execute("DELETE FROM results WHERE pack_digest=?", (checksum,))
            if in_mappings:
                conn.execute("DELETE FROM mappings WHERE src_pack=? OR dst_pack=?", (checksum, checksum))
            conn.execute("DELETE FROM packs WHERE digest=?", (checksum,))
            db.audit(conn, g.user, "pack.delete", {"digest": checksum, "pack_id": row["pack_id"], "force": force})
        cached_pack_content.cache_clear()
        return jsonify(deleted=checksum)

    @app.get("/api/v1/mappings")
    @user_required()
    def mappings():
        with db.connect() as conn:
            return jsonify(conn.all("SELECT * FROM mappings ORDER BY revision DESC,id LIMIT 500"))

    @app.post("/api/v1/mappings")
    @user_required(MAINTAINER)
    def create_mapping():
        payload = json_body()
        keys = [payload.get(key) for key in ("src_pack", "src_rule", "dst_pack", "dst_rule")]
        reason = payload.get("reason")
        if not all(isinstance(key, str) and 1 <= len(key) <= 160 for key in keys) or keys[0] == keys[2]:
            raise ReviewError("MAPPING_TARGET_INVALID")
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 1500:
            raise ReviewError("REASON_REQUIRED")
        with db.connect(write=True) as conn:
            rules = []
            for i in (0, 2):
                row = conn.one("SELECT content FROM packs WHERE digest=?", (keys[i],))
                if not row:
                    raise ReviewError("PACK_NOT_FOUND", 404)
                content = json.loads(row["content"])
                found = next((r for r in content["rules"].values() if r["id"] == keys[i+1]), None)
                if not found or found["implementation"]["state"] != "probe_defined":
                    raise ReviewError("MAPPING_PROBE_REQUIRED")
                rules.append(found)
            if (rules[0]["scope"] != rules[1]["scope"] or
                    rules[0]["implementation"]["probe"] != rules[1]["implementation"]["probe"]):
                raise ReviewError("MAPPING_PROBE_INCOMPATIBLE")
            ident = uid()
            created = conn.execute(
                """INSERT INTO mappings(id,src_pack,src_rule,dst_pack,dst_rule,state,author,reason)
                   VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(src_pack,src_rule,dst_pack,dst_rule) DO NOTHING""",
                (ident, *keys, "draft", g.user, reason.strip()),
            ).rowcount
            if not created:
                raise ReviewError("MAPPING_ALREADY_EXISTS", 409)
            db.audit(conn, g.user, "mapping.create", {"mapping": ident})
        return jsonify(id=ident), 201

    @app.post("/api/v1/mappings/<ident>/<action>")
    @user_required(APPROVER)
    def change_mapping(ident, action):
        if action not in {"publish", "disable"}:
            raise ReviewError("MAPPING_ACTION_INVALID")
        state = "active" if action == "publish" else "disabled"
        with db.connect(write=True) as conn:
            if conn.postgres:
                conn.execute("SELECT pg_advisory_xact_lock(602174)")
            row = conn.one("SELECT * FROM mappings WHERE id=?", (ident,))
            if not row:
                raise ReviewError("MAPPING_NOT_FOUND", 404)
            if row["state"] != state:
                if state == "active":
                    if row["author"] == g.user:
                        raise ReviewError("SELF_APPROVAL_FORBIDDEN", 403)
                    if conn.one("""SELECT id FROM mappings WHERE state='active' AND id<>? AND
                                 src_pack=? AND dst_pack=? AND (src_rule=? OR dst_rule=?)""",
                                (ident, row["src_pack"], row["dst_pack"], row["src_rule"], row["dst_rule"])):
                        raise ReviewError("MAPPING_NOT_ONE_TO_ONE", 409)
                conn.execute("UPDATE mappings SET state=?,revision=revision+1 WHERE id=?", (state, ident))
                db.audit(conn, g.user, "mapping." + action, {"mapping":ident})
        return jsonify(state=state)

    @app.post("/api/v1/scans/preflight")
    @user_required(SCANNER_ROLES)
    def preflight():
        matrix, jobs = make_plan(db, config, json_body())
        return jsonify(matrix=matrix, targets=len(jobs), checks=sum(len(j["checks"]) for j in jobs.values()))

    @app.get("/api/v1/scans")
    @user_required()
    def scans():
        with db.connect() as conn:
            return jsonify(conn.all("SELECT id,state,created,finished,owner FROM runs ORDER BY created DESC,id DESC LIMIT 200"))

    @app.post("/api/v1/scans")
    @user_required(SCANNER_ROLES)
    def new_scan():
        run = create_run(db, config, json_body(), g.user, request.headers.get("Idempotency-Key"))
        return jsonify(scan_id=run), 202

    @app.post("/api/v1/scans/<run>/cancel")
    @user_required(SCANNER_ROLES)
    def cancel_scan(run):
        row = cancel(db, run, g.user)
        if not row:
            raise ReviewError("SCAN_NOT_FOUND", 404)
        return jsonify(row)

    @app.get("/api/v1/scans/<run>")
    @user_required()
    def scan_status(run):
        # Report incomplete coverage separately from the pass rate for evaluated automatic
        # checks.
        with db.connect() as conn:
            row = conn.one("SELECT id,state,created,finished,snapshot FROM runs WHERE id=?", (run,))
            if not row:
                raise ReviewError("SCAN_NOT_FOUND", 404)
            stat = {r["verdict"]: r["n"] for r in conn.all(
                "SELECT verdict,COUNT(*) AS n FROM results WHERE run_id=? GROUP BY verdict", (run,))}
            severities = {r["severity"]: r["n"] for r in conn.all(
                "SELECT severity,COUNT(*) AS n FROM results WHERE run_id=? AND verdict='fail' GROUP BY severity", (run,))}
            tasks = conn.all("SELECT target_id,state,epoch,useful,gaps,reason FROM tasks WHERE run_id=? ORDER BY target_id", (run,))
        snapshot = json.loads(row.pop("snapshot"))
        planned = snapshot["rule_count"]
        recorded = sum(stat.values())
        if row["state"] in TERMINAL and planned > recorded:
            stat["not_executed"] = planned - recorded
        denom = stat.get("pass",0) + stat.get("fail",0)
        return jsonify(dict(row, targets=tasks, coverage=stat, severities=severities,
                            planned=planned, recorded=recorded, preflight=snapshot["preflight"],
                            compatibility_mode=snapshot.get("request", {}).get("compatibility_mode", "strict"),
                            incomplete=row["state"] != "completed", automatic_pass_rate=(stat.get("pass",0)/denom if denom else None)))

    @app.get("/api/v1/scans/<run>/results")
    @user_required()
    def results(run):
        # Apply a stable severity rank and result ID cursor so filtering and paging use the
        # same ordering.
        predicates, parameters = ["run_id=?"], [run]
        for public, column, options in (("severity","severity",SEVERITIES),("verdict","verdict",VERDICTS)):
            selected = request.args.get(public)
            if selected:
                if selected not in options:
                    raise ReviewError("FILTER_INVALID")
                predicates.append(f"{column}=?")
                parameters.append(selected)
        decision = request.args.get("review_state")
        if decision:
            if decision == "pending":
                predicates.append("decision IS NULL")
            else:
                if decision not in REVIEW_STATUS - {None,"risk_expired","risk_inactive"}:
                    raise ReviewError("FILTER_INVALID")
                predicates.append("decision=?")
                parameters.append(decision)
        cursor = request.args.get("cursor")
        if cursor:
            match = re.fullmatch(r"([1-6]):([0-9a-f]{32})", cursor)
            if not match:
                raise ReviewError("CURSOR_INVALID")
            predicates.append(f"({RANK}>? OR ({RANK}=? AND id>?))")
            parameters.extend((int(match[1]), int(match[1]), match[2]))
        with db.connect() as conn:
            if not conn.one("SELECT id FROM runs WHERE id=?", (run,)):
                raise ReviewError("SCAN_NOT_FOUND", 404)
            rows = conn.all(
                "SELECT " + RESULT_LIST_COLUMNS + ", " + RANK + " AS rank FROM results WHERE "
                + " AND ".join(predicates) + " ORDER BY rank,id LIMIT 101", parameters,
            )
            eff_cache = {}
            for row in rows[:100]:
                row["stamp"] = version_stamp(conn, row, cache=eff_cache)
        nxt = f"{rows[99]['rank']}:{rows[99]['id']}" if len(rows) > 100 else None
        return jsonify(rows=rows[:100], next_cursor=nxt)

    @app.get("/api/v1/results/<rid>")
    @user_required()
    def result_detail(rid):
        with db.connect() as conn:
            row = conn.one("SELECT * FROM results WHERE id=?", (rid,))
            if not row:
                raise ReviewError("RESULT_NOT_FOUND", 404)
            history = conn.all("SELECT * FROM review_events WHERE result_id=? ORDER BY created DESC,id DESC LIMIT 100", (rid,))
            stamp = version_stamp(conn, row)
        body = cached_pack_content(row["pack_digest"])
        return jsonify(result=dict(row, stamp=stamp,
                                   evidence=json.loads(row["evidence"]) if row["evidence"] else None),
                       rule=body["rules"][row["clause"]], source=body["manifest"]["source"], history=history)

    @app.post("/api/v1/results/<rid>/review")
    @user_required(REVIEWER)
    def review_result(rid):
        payload = json_body()
        change = review_input(payload)
        with db.connect(write=True) as conn:
            row = conn.one("SELECT * FROM results WHERE id=?", (rid,))
            if not row:
                raise ReviewError("RESULT_NOT_FOUND", 404)
            event = commit_review(conn, row, g.user, change, payload.get("expected"))
            db.audit(conn, g.user, "review.single", {"result":rid,"event":event})
        return jsonify(event=event)

    @app.post("/api/v1/results/<rid>/risk")
    @user_required(APPROVER)
    def approve(rid):
        return jsonify(event=approve_risk(db, rid, g.user, json_body()))

    @app.post("/api/v1/scans/<run>/review-batches/preview")
    @user_required(REVIEWER)
    def preview_batch(run):
        body = json_body()
        preview, counts = batch_preview(db, run, g.user, body.get("entries"), review_input(body))
        return jsonify(preview=preview, counts=counts)

    @app.post("/api/v1/scans/<run>/review-exports")
    @user_required(REVIEWER)
    def export(run):
        blob = export_xlsx(db, run, g.user, json_body().get("results"))
        return send_file(BytesIO(blob), mimetype=XLSX, as_attachment=True, download_name=f"review-{run}.xlsx")

    @app.post("/api/v1/scans/<run>/review-imports")
    @user_required(REVIEWER)
    def import_reviews(run):
        preview, counts = import_preview(db, config, run, g.user, file_body(".xlsx", 10_000_000))
        return jsonify(preview=preview, counts=counts)

    @app.post("/api/v1/scans/<run>/inheritance")
    @user_required(REVIEWER)
    def preview_inheritance(run):
        preview, counts = inheritance_preview(db, run, g.user, json_body().get("source_scan_id"))
        return jsonify(preview=preview, counts=counts)

    @app.post("/api/v1/scans/<run>/<operation>/<preview>/commit")
    @user_required(REVIEWER)
    def commit(run, operation, preview):
        kind = {"review-imports":"import","review-batches":"batch","inheritance":"inheritance"}.get(operation)
        if not kind:
            raise ReviewError("OPERATION_NOT_FOUND", 404)
        return jsonify(apply_preview(db, run, g.user, preview, kind))

    @app.get("/api/v1/scans/<run>/receipts/<preview>")
    @user_required(REVIEWER)
    def receipt(run, preview):
        with db.connect() as conn:
            row = conn.one("SELECT receipt FROM previews WHERE id=? AND run_id=? AND owner=?", (preview,run,g.user))
        if not row or not row["receipt"]:
            raise ReviewError("RECEIPT_NOT_FOUND", 404)
        return send_file(BytesIO(receipt_xlsx(json.loads(row["receipt"]))), mimetype=XLSX, as_attachment=True,
                         download_name=f"receipt-{preview}.xlsx")

    return app
