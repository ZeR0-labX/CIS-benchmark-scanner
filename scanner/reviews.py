"""Manage versioned findings reviews, offline workbooks, and explicitly selected inheritance."""

from datetime import date, datetime, time, timedelta, timezone
import hashlib
import hmac
from io import BytesIO
import json
import re
from zipfile import ZipFile

from openpyxl import Workbook, load_workbook

from .db import digest, encode, now, uid
from .packs import check_malware, validate_zip


SHEET_COLUMNS = (
    "row_token", "result_id", "review_version", "target", "clause", "title",
    "severity", "verdict", "decision", "reason", "valid_until",
)
TIMEZONE = timezone(timedelta(hours=8))
ROW_ID = re.compile(r"[0-9a-f]{32}")
DECISIONS = {"confirmed", "false_positive", "risk_request", "manual_pass", "manual_fail", "manual_na", "clear"}
SOURCE_DECISIONS = {"confirmed", "false_positive", "risk_accepted"}


class ReviewError(ValueError):
    def __init__(self, code, status=422):
        super().__init__(code)
        self.status = status


def expiry_date(text):
    # Convert a local calendar date into an exclusive midnight boundary for risk acceptance.
    if not isinstance(text, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", text.strip()):
        raise ReviewError("INVALID_VALID_UNTIL")
    try:
        day = date.fromisoformat(text.strip())
        boundary = int(datetime.combine(day + timedelta(days=1), time.min, TIMEZONE).timestamp())
    except (OverflowError, ValueError) as exc:
        raise ReviewError("INVALID_VALID_UNTIL") from exc
    if boundary <= now():
        raise ReviewError("RISK_EXPIRY_IN_PAST")
    return boundary


def _fetch_results_by_ids(conn, run_id, ids, chunk_size=500):
    # Fetch results in bounded IN-clause chunks to avoid N+1 queries on both SQLite and PostgreSQL.
    unique_ids = sorted(set(ids))
    records = {}
    for start in range(0, len(unique_ids), chunk_size):
        chunk = unique_ids[start:start + chunk_size]
        placeholders = ",".join("?" for _ in chunk)
        rows = conn.all(
            f"SELECT * FROM results WHERE run_id=? AND id IN ({placeholders})",
            (run_id, *chunk),
        )
        for row in rows:
            records[row["id"]] = row
    return records


def effective(conn, row, seen=None, cache=None):
    # Derive current risk validity from both the expiration time and any inherited source
    # decision.
    if cache is not None and row["id"] in cache:
        return cache[row["id"]]
    decision = row["decision"]
    if decision not in {"risk_request", "risk_accepted"}:
        if cache is not None:
            cache[row["id"]] = decision
        return decision
    if not row["expiry"] or row["expiry"] <= now():
        if cache is not None:
            cache[row["id"]] = "risk_expired"
        return "risk_expired"
    if decision != "risk_accepted":
        if cache is not None:
            cache[row["id"]] = decision
        return decision
    seen = set(seen) if seen else set()
    if row["id"] in seen or len(seen) >= 16:
        return "risk_inactive"
    seen.add(row["id"])
    event = conn.one("SELECT source FROM review_events WHERE id=?", (row["review_event"],))
    result = decision
    if event and event["source"]:
        src = json.loads(event["source"])
        original = conn.one("SELECT * FROM results WHERE id=?", (src["source_result"],))
        if (not original or original["review_event"] != src["source_event"]
                or effective(conn, original, seen, cache) != "risk_accepted"):
            result = "risk_inactive"
    if cache is not None:
        cache[row["id"]] = result
    return result


def version_stamp(conn, row, cache=None):
    return [row["review_version"], effective(conn, row, cache=cache)]


def review_input(payload):
    decision = payload.get("decision")
    reason = payload.get("reason")
    if decision not in DECISIONS or not isinstance(reason, str) or not (1 <= len(reason.strip()) <= 1500):
        raise ReviewError("REVIEW_DECISION_OR_REASON_INVALID")
    value = payload.get("valid_until")
    expiration = expiry_date(value) if decision == "risk_request" else None
    if decision != "risk_request" and value not in {None, ""}:
        raise ReviewError("UNEXPECTED_VALID_UNTIL")
    return {"decision": decision, "reason": reason.strip(), "expiry": expiration}


def permit_decision(conn, row, action, cache=None):
    current = effective(conn, row, cache=cache)
    manual = row["verdict"] == "manual"
    if action.startswith("manual_"):
        if not manual:
            raise ReviewError("NOT_MANUAL_RULE")
    elif action == "clear":
        if not current:
            raise ReviewError("REVIEW_NOT_SET")
    elif row["verdict"] != "fail" and not (manual and current == "manual_fail"):
        raise ReviewError("RESULT_NOT_ACTIONABLE")


def commit_review(conn, row, actor, change, expected, source=None, force_decision=None):
    # Compare the visible review stamp before advancing the version and appending a review
    # event.
    if not isinstance(expected, list) or expected != version_stamp(conn, row):
        raise ReviewError("REVIEW_VERSION_CONFLICT", 409)
    decision = change["decision"] if force_decision is None else force_decision
    if force_decision is None:
        permit_decision(conn, row, decision)
    expiration = change.get("expiry")
    if expiration is not None and expiration <= now():
        raise ReviewError("RISK_EXPIRY_IN_PAST")
    event = uid()
    changed = conn.execute(
        """UPDATE results SET decision=?,expiry=?,review_event=?,review_version=review_version+1
           WHERE id=? AND review_version=?""",
        (None if decision == "clear" else decision, expiration, event, row["id"], row["review_version"]),
    ).rowcount
    if changed != 1:
        raise ReviewError("REVIEW_VERSION_CONFLICT", 409)
    conn.execute("INSERT INTO review_events VALUES(?,?,?,?,?,?,?,?)",
                 (event, row["id"], now(), actor, decision, change["reason"], expiration, encode(source) if source else None))
    return event


def approve_risk(db, result_id, actor, payload):
    # Require an independent approver and an unchanged, still-active risk request.
    with db.connect(write=True) as conn:
        row = conn.one("SELECT * FROM results WHERE id=?", (result_id,))
        if not row:
            raise ReviewError("RESULT_NOT_FOUND", 404)
        requested = conn.one("SELECT * FROM review_events WHERE id=?", (row["review_event"],))
        if not requested or requested["decision"] != "risk_request" or effective(conn, row) != "risk_request":
            raise ReviewError("NO_ACTIVE_RISK_REQUEST", 409)
        if requested["actor"] == actor:
            raise ReviewError("SELF_APPROVAL_FORBIDDEN", 403)
        if payload.get("action") not in {"approve", "reject"}:
            raise ReviewError("RISK_ACTION_INVALID")
        reason = payload.get("reason")
        if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 1500:
            raise ReviewError("REASON_REQUIRED")
        decision = "risk_accepted" if payload["action"] == "approve" else "risk_rejected"
        change = {"reason": reason.strip(), "expiry": row["expiry"] if decision == "risk_accepted" else None}
        event = commit_review(conn, row, actor, change, payload.get("expected"), force_decision=decision)
        db.audit(conn, actor, "risk." + payload["action"], {"result": result_id, "request": requested["id"], "event": event})
        return event


def make_preview(conn, run_id, actor, kind, content, seconds=900):
    preview = uid()
    conn.execute("INSERT INTO previews VALUES(?,?,?,?,?,?,?)",
                 (preview, run_id, actor, kind, now() + seconds, encode(content), None))
    return preview


def verify_run(conn, run_id):
    if not conn.one("SELECT id FROM runs WHERE id=?", (run_id,)):
        raise ReviewError("SCAN_NOT_FOUND", 404)


def batch_preview(db, run, actor, entries, change):
    if not isinstance(entries, list) or not 1 <= len(entries) <= 1000:
        raise ReviewError("BATCH_LIMIT")
    inputs = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ReviewError("BATCH_RESULT_INVALID")
        result_id = entry.get("id")
        if not isinstance(result_id, str) or not ROW_ID.fullmatch(result_id) or result_id in inputs:
            raise ReviewError("BATCH_RESULT_INVALID")
        inputs[result_id] = entry.get("expected")
    with db.connect(write=True) as conn:
        verify_run(conn, run)
        records = _fetch_results_by_ids(conn, run, inputs.keys())
        eff_cache = {}
        planned = []
        for result, version in sorted(inputs.items()):
            record = records.get(result)
            item = {"id": result, "expected": version, "change": change}
            try:
                if not record:
                    raise ReviewError("RESULT_NOT_FOUND", 404)
                if version != version_stamp(conn, record, cache=eff_cache):
                    raise ReviewError("REVIEW_VERSION_CONFLICT", 409)
                permit_decision(conn, record, change["decision"], cache=eff_cache)
            except ReviewError as exc:
                item.update(pre_status="error", code=str(exc), http=exc.status)
            planned.append(item)
        return make_preview(conn, run, actor, "batch", planned), summarize(planned)


def set_text(cell, value):
    cell.value = "" if value is None else str(value)
    cell.data_type = "s"


def export_token(secret, export_id, run_id, result_id, stamp):
    # Bind a workbook row to its export, scan, result, and original review stamp.
    payload = encode([export_id, run_id, result_id, stamp])
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


def export_xlsx(db, run_id, actor, selected=None):
    if selected is not None and (not isinstance(selected, list) or len(selected) > 10_000
                                 or any(not isinstance(r, str) or not ROW_ID.fullmatch(r) for r in selected)):
        raise ReviewError("EXPORT_SELECTION_INVALID")
    with db.connect(write=True) as conn:
        verify_run(conn, run_id)
        if selected is None:
            records = conn.all("SELECT * FROM results WHERE run_id=? AND verdict IN ('fail','manual') ORDER BY id LIMIT 10001",
                               (run_id,))
        else:
            unique_selected = sorted(set(selected))
            fetched = _fetch_results_by_ids(conn, run_id, unique_selected)
            records = []
            for result_id in unique_selected:
                row = fetched.get(result_id)
                if not row or row["verdict"] not in {"fail", "manual"}:
                    raise ReviewError("EXPORT_SELECTION_INVALID")
                records.append(row)
        if len(records) > 10_000:
            raise ReviewError("EXPORT_ROW_LIMIT")
        eff_cache = {}
        stamps = {r["id"]: version_stamp(conn, r, cache=eff_cache) for r in records}
        export_id = make_preview(conn, run_id, actor, "export", stamps, seconds=30*86400)
        db.audit(conn, actor, "review.export", {"scan": run_id, "export": export_id, "count": len(records)})
    book = Workbook()
    instructions = book.active
    instructions.title = "Instructions"
    instructions.append(["schema_version", "1"])
    instructions.append(["export_id", export_id])
    instructions.append(["scan_id", run_id])
    instructions.append(["说明", "仅编辑 decision、reason、valid_until。日期用 YYYY-MM-DD 文本。"])
    instructions.append(["decision", ", ".join(sorted(DECISIONS))])
    findings = book.create_sheet("Findings")
    findings.append(SHEET_COLUMNS)
    findings.freeze_panes = "D2"
    findings.auto_filter.ref = f"A1:K{len(records)+1}"
    for i, row in enumerate(records, 2):
        values = (export_token(db.secret, export_id, run_id, row["id"], stamps[row["id"]]), row["id"],
                  row["review_version"], row["target_id"], row["clause"], row["title"],
                  row["severity"], row["verdict"], "", "", "")
        for j, value in enumerate(values, 1):
            set_text(findings.cell(i, j), value)
        findings.cell(i, 11).number_format = "@"
    for col, width in {"A":24,"B":28,"C":17,"D":24,"E":12,"F":62,"G":14,"H":16,"I":22,"J":44,"K":17}.items():
        findings.column_dimensions[col].width = width
    buffer = BytesIO()
    book.save(buffer)
    if buffer.tell() > 10_000_000:
        raise ReviewError("EXPORT_FILE_LIMIT")
    return buffer.getvalue()


def open_excel(blob, config):
    # Limit workbook archive members before opening the sheet and reject external
    # relationships.
    check_malware(blob, config)
    entries = validate_zip(blob, 10_000_000, 45_000_000, 100)
    fixed = {"[Content_Types].xml", "_rels/.rels", "docProps/core.xml", "docProps/app.xml",
             "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/styles.xml", "xl/theme/theme1.xml",
             "xl/sharedStrings.xml", "xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml"}
    if entries - fixed or not {"xl/workbook.xml", "xl/worksheets/sheet2.xml"} <= entries:
        raise ReviewError("WORKBOOK_ACTIVE_CONTENT_OR_LAYOUT_REJECTED")
    with ZipFile(BytesIO(blob)) as container:
        for name in entries:
            if name.endswith(".rels") and re.search(rb"TargetMode\s*=\s*['\"]External['\"]", container.read(name), re.I):
                raise ReviewError("WORKBOOK_EXTERNAL_LINK_REJECTED")
    try:
        return load_workbook(BytesIO(blob), read_only=True, data_only=False, keep_links=False)
    except Exception as exc:
        raise ReviewError("WORKBOOK_INVALID") from exc


def import_preview(db, config, run, actor, blob):
    # Validate editable cells and original row tokens, then freeze eligible changes and per-
    # row errors.
    book = open_excel(blob, config)
    try:
        if book.sheetnames != ["Instructions", "Findings"]:
            raise ReviewError("WORKBOOK_SHEETS_INVALID")
        metadata = [row for row in book["Instructions"].iter_rows(min_row=1, max_row=3, max_col=2, values_only=True)]
        if [r[0] for r in metadata] != ["schema_version", "export_id", "scan_id"] or metadata[0][1] != "1":
            raise ReviewError("WORKBOOK_VERSION_INVALID")
        export_id = metadata[1][1]
        if not isinstance(export_id, str) or not ROW_ID.fullmatch(export_id) or metadata[2][1] != run:
            raise ReviewError("WORKBOOK_SCAN_MISMATCH")
        sheet = book["Findings"]
        if (sheet.max_row or 0) > 10001 or (sheet.max_column or 0) > 11:
            raise ReviewError("WORKBOOK_ROW_OR_COLUMN_LIMIT")
        sheet.reset_dimensions()
        with db.connect(write=True) as conn:
            export = conn.one("SELECT * FROM previews WHERE id=? AND kind='export' AND run_id=?", (export_id, run))
            if not export or export["expires"] <= now():
                raise ReviewError("EXPORT_MISSING_OR_EXPIRED")
            stamps = json.loads(export["content"])
            records_by_id = _fetch_results_by_ids(conn, run, stamps.keys())
            eff_cache = {}
            rows = sheet.iter_rows(max_col=11)
            if tuple(cell.value for cell in next(rows, [])) != SHEET_COLUMNS:
                raise ReviewError("WORKBOOK_COLUMNS_INVALID")
            planned = []
            seen = set()
            for i, cells in enumerate(rows, 2):
                if i > 10001:
                    raise ReviewError("WORKBOOK_ROW_OR_COLUMN_LIMIT")
                vals = [c.value for c in cells]
                if len(vals) < 11:
                    vals.extend([None] * (11 - len(vals)))
                rid = vals[1] if isinstance(vals[1], str) and ROW_ID.fullmatch(vals[1]) else None
                row = {"row": i, "id": rid}
                try:
                    if any(c.data_type == "f" for c in cells):
                        raise ReviewError("FORMULA_FORBIDDEN")
                    if vals[8] in {None, ""}:
                        planned.append(dict(row, pre_status="skipped"))
                        continue
                    if rid is None:
                        raise ReviewError("WORKBOOK_ROW_TOKEN_INVALID")
                    if rid in seen:
                        raise ReviewError("DUPLICATE_RESULT_IN_WORKBOOK")
                    seen.add(rid)
                    expected = stamps.get(rid)
                    token = export_token(db.secret, export_id, run, rid, expected) if expected is not None else ""
                    if not token or not isinstance(vals[0], str) or not hmac.compare_digest(vals[0], token) or str(vals[2]) != str(expected[0]):
                        raise ReviewError("WORKBOOK_ROW_TOKEN_INVALID")
                    record = records_by_id.get(rid)
                    if not record or version_stamp(conn, record, cache=eff_cache) != expected:
                        raise ReviewError("REVIEW_VERSION_CONFLICT", 409)
                    change = review_input(dict(zip(SHEET_COLUMNS[8:], vals[8:])))
                    permit_decision(conn, record, change["decision"], cache=eff_cache)
                    planned.append(dict(row, expected=expected, change=change))
                except (TypeError, ReviewError) as exc:
                    planned.append(dict(row, pre_status="error", code=str(exc) if isinstance(exc, ReviewError) else "WORKBOOK_CELL_INVALID", http=getattr(exc, "status", 422)))
            duplicate_ids = {x["id"] for x in planned if x.get("id") and x.get("code") == "DUPLICATE_RESULT_IN_WORKBOOK"}
            if duplicate_ids:
                for row in planned:
                    if row.get("id") in duplicate_ids:
                        row.update(pre_status="error", code="DUPLICATE_RESULT_IN_WORKBOOK", http=422)
            preview = make_preview(conn, run, actor, "import", planned)
            return preview, summarize(planned)
    finally:
        book.close()


def summarize(planned):
    result = {"eligible": 0, "skipped": 0, "error": 0}
    for row in planned:
        result[row.get("pre_status", "eligible")] += 1
    return result


def matching_mapping(conn, src, dst):
    if src["pack_digest"] == dst["pack_digest"]:
        return {} if src["rule_id"] == dst["rule_id"] else None
    rows = conn.all(
        """SELECT * FROM mappings WHERE src_pack=? AND src_rule=? AND dst_pack=? AND dst_rule=? AND state='active'""",
        (src["pack_digest"], src["rule_id"], dst["pack_digest"], dst["rule_id"]),)
    return rows[0] if len(rows) == 1 else None


def inheritance_preview(db, run_id, actor, source_id):
    # Select unambiguous candidates using current evidence, scope, and an approved rule
    # mapping when required.
    if run_id == source_id:
        raise ReviewError("SOURCE_SCAN_MUST_DIFFER")
    with db.connect(write=True) as conn:
        verify_run(conn, run_id)
        source = conn.one("SELECT state FROM runs WHERE id=?", (source_id,))
        if not source or source["state"] not in {"completed", "partial"}:
            raise ReviewError("SOURCE_SCAN_NOT_ELIGIBLE")
        rows = conn.all("SELECT * FROM results WHERE run_id=? AND verdict='fail' ORDER BY id LIMIT 10001", (run_id,))
        if len(rows) > 10000:
            raise ReviewError("INHERITANCE_ROW_LIMIT")
        src_rows = conn.all(
            """SELECT * FROM results WHERE run_id=? AND verdict='fail'
               AND decision IN ('confirmed','false_positive','risk_accepted') ORDER BY id LIMIT 10001""", (source_id,))
        if len(src_rows) > 10000:
            raise ReviewError("INHERITANCE_ROW_LIMIT")
        source_by_scope = {}
        eff_cache = {}
        for src in src_rows:
            if effective(conn, src, cache=eff_cache) in SOURCE_DECISIONS:
                source_by_scope.setdefault(src["scope_key"], []).append(src)
        active_mappings = {}
        if any(r["pack_digest"] != s["pack_digest"] for r in rows for s in source_by_scope.get(r["scope_key"], ())):
            for mapping_row in conn.all("SELECT * FROM mappings WHERE state='active'"):
                key = (mapping_row["src_pack"], mapping_row["src_rule"],
                       mapping_row["dst_pack"], mapping_row["dst_rule"])
                active_mappings.setdefault(key, []).append(mapping_row)
        planned = []
        for row in rows:
            candidates = []
            if not row["decision"] and row["evidence_hash"]:
                for src in source_by_scope.get(row["scope_key"], []):
                    if row["evidence_hash"] != src["evidence_hash"]:
                        continue
                    if src["pack_digest"] == row["pack_digest"]:
                        mapping = {} if src["rule_id"] == row["rule_id"] else None
                    else:
                        matches = active_mappings.get(
                            (src["pack_digest"], src["rule_id"], row["pack_digest"], row["rule_id"]),
                            (),
                        )
                        mapping = matches[0] if len(matches) == 1 else None
                    if mapping is not None:
                        candidates.append((src, mapping))
            if len(candidates) == 1:
                src, mapping = candidates[0]
                planned.append({"id": row["id"], "expected": version_stamp(conn, row, cache=eff_cache),
                                "source_result": src["id"], "source_event": src["review_event"],
                                "source_stamp": version_stamp(conn, src, cache=eff_cache),
                                "mapping_id": mapping.get("id"), "mapping_revision": mapping.get("revision")})
            else:
                planned.append({"id":row["id"],"pre_status":"skipped","code":"NO_UNAMBIGUOUS_COMPATIBLE_REVIEW"})
        return make_preview(conn, run_id, actor, "inheritance", planned), summarize(planned)


def apply_preview(db, run_id, actor, preview_id, kind):
    # Recheck source and target state before committing each row. Persist the receipt for
    # idempotent retries.
    with db.connect(write=True) as conn:
        row = conn.one(
            """SELECT * FROM previews WHERE id=? AND run_id=? AND owner=? AND kind=?""" +
            (" FOR UPDATE" if conn.postgres else ""), (preview_id, run_id, actor, kind))
        if not row:
            raise ReviewError("PREVIEW_NOT_FOUND", 404)
        if row["receipt"]:
            return json.loads(row["receipt"])
        if row["expires"] <= now():
            raise ReviewError("PREVIEW_EXPIRED", 409)
        planned = json.loads(row["content"])
        outcomes = []
        for item in sorted(planned, key=lambda x: (x.get("id") or "", x.get("row", 0))):
            info = {"result_id": item["id"], "row": item.get("row")}
            if "pre_status" in item:
                outcomes.append(dict(info, status=item["pre_status"], code=item.get("code"), http=item.get("http")))
                continue
            record = conn.one("SELECT * FROM results WHERE run_id=? AND id=?", (run_id, item["id"]))
            try:
                if not record:
                    raise ReviewError("RESULT_NOT_FOUND", 404)
                if kind == "inheritance":
                    original = conn.one("SELECT * FROM results WHERE id=?", (item["source_result"],))
                    if (not original or original["review_event"] != item["source_event"] or
                            version_stamp(conn, original) != item["source_stamp"] or record["decision"] or
                            not record["evidence_hash"] or record["evidence_hash"] != original["evidence_hash"]):
                        raise ReviewError("INHERITANCE_SOURCE_CHANGED", 409)
                    mapping = matching_mapping(conn, original, record)
                    if mapping is None or mapping.get("id") != item["mapping_id"] or mapping.get("revision") != item["mapping_revision"]:
                        raise ReviewError("INHERITANCE_MAPPING_CHANGED", 409)
                    decision = effective(conn, original)
                    if decision not in SOURCE_DECISIONS:
                        raise ReviewError("INHERITANCE_SOURCE_CHANGED", 409)
                    change = {"reason":"从指定历史扫描继承", "expiry":original["expiry"]}
                    event = commit_review(conn, record, actor, change, item["expected"],
                                          source={k:item[k] for k in ("source_result","source_event","mapping_id","mapping_revision")},
                                          force_decision=decision)
                else:
                    event = commit_review(conn, record, actor, item["change"], item["expected"])
                outcomes.append(dict(info, status="applied", event_id=event))
            except ReviewError as exc:
                outcomes.append(dict(info, status="error", code=str(exc), http=exc.status,
                                     current_version=record["review_version"] if record else None,
                                     current_decision=effective(conn, record) if record else None,
                                     exported_version=item["expected"][0] if isinstance(item.get("expected"),list) and item["expected"] else None))
        counts = {status: sum(o["status"] == status for o in outcomes) for status in ("applied","error","skipped")}
        receipt = {"preview": preview_id, "counts": counts, "rows": outcomes}
        conn.execute("UPDATE previews SET receipt=? WHERE id=?", (encode(receipt), preview_id))
        db.audit(conn, actor, f"review.{kind}", {"scan": run_id, "preview": preview_id, "counts": counts})
        return receipt


def receipt_xlsx(receipt):
    book = Workbook()
    sheet = book.active
    sheet.title = "Receipt"
    columns = ["row","result_id","status","code","http","exported_version","current_version","current_decision","event_id"]
    sheet.append(columns)
    for i, row in enumerate(receipt["rows"], 2):
        for j, key in enumerate(columns, 1):
            set_text(sheet.cell(i, j), row.get(key))
    output = BytesIO()
    book.save(output)
    return output.getvalue()
