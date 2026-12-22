"""Exercise pack validation, scan recovery, and reviewer workflows against an isolated database."""

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest

from openpyxl import load_workbook

from scanner.__main__ import account
from scanner.db import Database, now
from scanner.packs import document_pack, import_pack
from scanner.reviews import ReviewError, expiry_date
from scanner.scans import assess, claim, run_task
from scanner.settings import settings
from scanner.web import create_app


class ScannerFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pack_folder = settings()["packs"]
        cls.archive = (cls.pack_folder / "cis-docker-v1.8.0.zip").read_bytes()

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        self.config = dict(settings(), db="sqlite:///" + str(directory / "test.db"), key="9" * 64,
                           inventory=directory / "assets.json", demo=True, credentials=directory,
                           require_av=False, clamav="", secure_cookie=False)
        self.db = Database(self.config["db"], self.config["key"])
        self.db.initialize()
        account(self.db, "admin", "testing-admin-password", ["admin"])
        account(self.db, "approver", "testing-other-password", ["approver"])
        self.checksum = import_pack(self.db, "system", self.archive, self.config, trusted=True)["digest"]
        app = create_app(self.config)
        app.testing = True
        self.client = app.test_client()
        self.other = app.test_client()
        self.headers = self.login(self.client, "admin", "testing-admin-password")
        self.other_headers = self.login(self.other, "approver", "testing-other-password")
        self.assertEqual(self.post("/rule-packs/" + self.checksum + "/publish", {}).status_code, 200)

    def login(self, client, user, password):
        response = client.post("/api/v1/login", json={"username":user,"password":password})
        self.assertEqual(response.status_code, 200)
        return {"X-CSRF-Token": response.json["csrf"]}

    def post(self, path, data, extra=None):
        return self.client.post("/api/v1" + path, json=data, headers={**self.headers, **(extra or {})})

    def start(self, key, execute=True):
        selection = {"targets":["demo-docker"],"packs":[{"digest":self.checksum,"profiles":["linux-l1"]}]}
        preflight = self.post("/scans/preflight", selection)
        self.assertEqual(preflight.json["checks"], 84)
        response = self.post("/scans", selection, {"Idempotency-Key":key})
        self.assertEqual(response.status_code, 202, response.json)
        scan = response.json["scan_id"]
        self.assertEqual(self.post("/scans", selection, {"Idempotency-Key":key}).json["scan_id"], scan)
        if execute:
            task = claim(self.db)
            self.assertEqual(task["run_id"], scan)
            run_task(self.db, self.config, task)
            row = self.client.get("/api/v1/scans/" + scan).json
            self.assertEqual(row["state"], "completed", row)
            self.assertEqual(row["recorded"], 84)
        return scan

    def result(self, scan, verdict):
        rows = self.client.get(f"/api/v1/scans/{scan}/results?verdict={verdict}").json["rows"]
        return rows[0]

    def test_packs_and_profiles(self):
        expected = {"cis-docker-v1.2.0.zip":121, "cis-docker-v1.7.0.zip":123,
                    "cis-docker-v1.8.0.zip":124, "cis-docker-v1.9.0.zip":123,
                    "cis-kubernetes-v2.0.0.zip":131, "cis-ubuntu-22.04-lts-v3.0.0.zip":306}
        self.assertEqual({p.name for p in self.pack_folder.glob("*.zip")}, expected.keys())
        for name, total in expected.items():
            _, content = document_pack((self.pack_folder / name).read_bytes())
            self.assertEqual(len(content["rules"]), total)
        # Verify dynamic Docker minimum version check for v1.2.0 (min 18.09)
        from scanner.targets import compatibility_check
        _, v12 = document_pack((self.pack_folder / "cis-docker-v1.2.0.zip").read_bytes())
        profiles_v12 = [v12["profiles"]["linux-l1"]]
        asset_1809 = {"products": {"docker": {"version": "18.09.7", "roles": ["linux"]}}}
        asset_1803 = {"products": {"docker": {"version": "18.03.1", "roles": ["linux"]}}}
        self.assertEqual(compatibility_check(asset_1809, v12["manifest"], profiles_v12, mode="strict"), (None, None))
        self.assertEqual(compatibility_check(asset_1803, v12["manifest"], profiles_v12, mode="strict"), ("DOCKER_VERSION_MISMATCH", None))
        self.assertEqual(compatibility_check(asset_1803, v12["manifest"], profiles_v12, mode="compatible"), (None, "DOCKER_VERSION_MISMATCH"))
        # Verify scope_key does not raise KeyError on swarm-scoped rules when asset has no swarm_id
        from scanner.scans import scope_key
        no_swarm_asset = {"id": "host-1803", "host_id": "host-1803", "products": {"docker": {"version": "18.03.1", "roles": ["linux"]}}}
        self.assertIn("host-1803", scope_key(no_swarm_asset, v12["rules"]["7.1"], "docker"))
        # Verify rule pack deletion (active blocked -> disable -> delete)
        v12_digest = import_pack(self.db, "system", (self.pack_folder / "cis-docker-v1.2.0.zip").read_bytes(), self.config, trusted=True)["digest"]
        self.assertEqual(self.client.delete("/api/v1/rule-packs/" + self.checksum, headers=self.headers).status_code, 409)
        self.assertEqual(self.client.delete("/api/v1/rule-packs/" + v12_digest, headers=self.headers).status_code, 200)
        self.assertNotIn(v12_digest, [p["digest"] for p in self.client.get("/api/v1/rule-packs").json])

    def test_automatic_review_batch_and_inheritance(self):
        first = self.start("first")
        finding = self.result(first, "fail")
        self.assertEqual(finding["clause"], "3.2")
        payload = {"entries":[{"id":finding["id"],"expected":finding["stamp"]}],
                   "decision":"confirmed","reason":"已核对服务文件权限"}
        draft = self.post(f"/scans/{first}/review-batches/preview", payload)
        self.assertEqual(draft.status_code, 200, draft.json)
        endpoint = f"/scans/{first}/review-batches/{draft.json['preview']}/commit"
        receipt = self.post(endpoint, {}).json
        self.assertEqual(receipt["counts"]["applied"], 1)
        self.assertEqual(self.post(endpoint, {}).json, receipt)
        second = self.start("second")
        inherited = self.post(f"/scans/{second}/inheritance", {"source_scan_id":first})
        self.assertEqual(inherited.json["counts"]["eligible"], 1)
        applied = self.post(f"/scans/{second}/inheritance/{inherited.json['preview']}/commit", {})
        self.assertEqual(applied.json["counts"]["applied"], 1)
        self.assertEqual(self.result(second, "fail")["stamp"], [1, "confirmed"])

    def test_spreadsheet_round_trip_and_conflict(self):
        scan = self.start("offline")
        selected = self.result(scan, "manual")
        finding = self.result(scan, "fail")
        wb_blob = self.post(f"/scans/{scan}/review-exports", {"results":[selected["id"],finding["id"]]})
        self.assertEqual(wb_blob.status_code, 200, wb_blob.json)
        book = load_workbook(BytesIO(wb_blob.data))
        for row in range(2, 4):
            sheet = book["Findings"]
            sheet.cell(row,9).value = "manual_pass" if sheet.cell(row,2).value == selected["id"] else "confirmed"
            sheet.cell(row,10).value = "已核对"
        buffer = BytesIO()
        book.save(buffer)
        self.assertEqual(self.post("/results/" + finding["id"] + "/review",
                                   {"expected":finding["stamp"],"decision":"confirmed","reason":"先在线处理"}).status_code,200)
        imported = self.client.post(f"/api/v1/scans/{scan}/review-imports",
            data={"file":(BytesIO(buffer.getvalue()),"input.xlsx")}, headers=self.headers)
        self.assertEqual(imported.status_code,200,imported.json)
        self.assertEqual(imported.json["counts"], {"eligible":1,"error":1,"skipped":0})
        endpoint = f"/scans/{scan}/review-imports/{imported.json['preview']}/commit"
        receipt = self.post(endpoint,{}).json
        self.assertEqual(receipt["counts"], {"applied":1,"error":1,"skipped":0})
        self.assertEqual(self.post(endpoint,{}).json, receipt)
        response = self.client.get(f"/api/v1/scans/{scan}/receipts/{imported.json['preview']}")
        self.assertEqual(response.status_code,200)

    def test_risk_approval_and_invalid_date(self):
        scan = self.start("risk")
        row = self.result(scan, "fail")
        route = "/results/" + row["id"]
        data = {"decision":"risk_request","expected":row["stamp"],"reason":"临时业务窗口",
                "valid_until":"2099-02-01"}
        self.assertEqual(self.post(route + "/review", data).status_code,200)
        updated = self.result(scan, "fail")
        approval = {"action":"approve","expected":updated["stamp"],"reason":"独立审批"}
        self.assertEqual(self.post(route + "/risk",approval).status_code,403)
        self.assertEqual(self.other.post("/api/v1" + route + "/risk", json=approval,
                                         headers=self.other_headers).status_code,200)
        self.assertEqual(self.result(scan,"fail")["stamp"], [2,"risk_accepted"])
        for value in ["2099-02-30","2099-02-01T10:00:00+08:00",12345]:
            with self.assertRaises(ReviewError):
                expiry_date(value)

    def test_lease_fencing_and_cancel(self):
        scan = self.start("cancel", execute=False)
        first = claim(self.db)
        with self.db.connect(write=True) as conn:
            conn.execute("UPDATE tasks SET lease_until=? WHERE id=?", (now()-1, first["id"]))
        second = claim(self.db)
        self.assertGreater(second["epoch"], first["epoch"])
        run_task(self.db, self.config, first)
        self.assertEqual(self.client.get("/api/v1/scans/" + scan).json["recorded"], 0)
        self.assertEqual(self.post(f"/scans/{scan}/cancel",{}).json["state"], "canceling")
        run_task(self.db,self.config,second)
        row = self.client.get("/api/v1/scans/" + scan).json
        self.assertEqual(row["state"], "canceled")
        self.assertTrue(row["incomplete"])
        self.assertEqual(row["coverage"], {"not_executed":84})

    def test_validator_rejects_permission_and_secret(self):
        _, doc = document_pack(self.archive)
        probe = doc["rules"]["3.2"]["implementation"]["probe"]
        sample = {"status":"ok","observed":[{"type":"file","mode":"0620"}]}
        self.assertEqual(assess(probe,sample)[0],"fail")
        sample["observed"][0]["mode"] = "password=do-not-store"
        self.assertEqual(assess(probe,sample),("collection_error","EVIDENCE_INVALID_OR_REDACTED",None))

    def test_mixed_targets_preserve_pending_adapters(self):
        packs = []
        for filename, profile in [
            ("cis-kubernetes-v2.0.0.zip", "control-plane-l1"),
            ("cis-ubuntu-22.04-lts-v3.0.0.zip", "server-l1"),
        ]:
            blob = (self.pack_folder / filename).read_bytes()
            checksum = import_pack(self.db,"system",blob,self.config,trusted=True)["digest"]
            self.assertEqual(self.post(f"/rule-packs/{checksum}/publish",{}).status_code,200)
            packs.append({"digest":checksum,"profiles":[profile]})
        payload = {"targets":["demo-kubernetes","demo-ubuntu"],"packs":packs}
        response = self.post("/scans",payload,{"Idempotency-Key":"mixed"})
        self.assertEqual(response.status_code,202,response.json)
        scan = response.json["scan_id"]
        for _ in range(2):
            task = claim(self.db)
            self.assertEqual(task["run_id"],scan)
            run_task(self.db,self.config,task)
        status = self.client.get("/api/v1/scans/" + scan).json
        self.assertEqual(status["state"],"partial")
        self.assertEqual(status["recorded"],status["planned"])
        self.assertEqual(len(status["targets"]),2)
        self.assertGreater(status["coverage"]["not_evaluated"],0)
        self.assertNotIn("collection_error",status["coverage"])

    def test_spreadsheet_invalid_result_ids_do_not_corrupt_skipped_rows(self):
        scan = self.start("invalid-ids")
        finding = self.result(scan, "fail")
        wb_blob = self.post(f"/scans/{scan}/review-exports", {"results":[finding["id"]]})
        self.assertEqual(wb_blob.status_code, 200, wb_blob.json)
        book = load_workbook(BytesIO(wb_blob.data))
        sheet = book["Findings"]
        # Row 2: valid row left blank -> skipped
        # Row 3: invalid result_id with empty decision -> skipped
        sheet.append(["bad", "invalid-id", 0, "demo-docker", "3.2", "title", "high", "fail", "", "", ""])
        # Row 4 & 5: two rows with invalid/missing result_id and non-empty decision -> WORKBOOK_ROW_TOKEN_INVALID
        sheet.append(["bad", "not-hex", 0, "demo-docker", "3.2", "title", "high", "fail", "confirmed", "reason", ""])
        sheet.append(["bad", "", 0, "demo-docker", "3.2", "title", "high", "fail", "confirmed", "reason", ""])
        buffer = BytesIO()
        book.save(buffer)
        imported = self.client.post(f"/api/v1/scans/{scan}/review-imports",
            data={"file":(BytesIO(buffer.getvalue()),"input.xlsx")}, headers=self.headers)
        self.assertEqual(imported.status_code, 200, imported.json)
        self.assertEqual(imported.json["counts"], {"eligible":0,"error":2,"skipped":2})
        receipt = self.post(f"/scans/{scan}/review-imports/{imported.json['preview']}/commit", {}).json
        self.assertEqual(receipt["counts"], {"applied":0,"error":2,"skipped":2})
        error_codes = [r["code"] for r in receipt["rows"] if r["status"] == "error"]
        self.assertEqual(error_codes, ["WORKBOOK_ROW_TOKEN_INVALID", "WORKBOOK_ROW_TOKEN_INVALID"])

    def test_graceful_shutdown_releases_lease_for_resume(self):
        scan = self.start("shutdown", execute=False)
        first = claim(self.db)
        stop = threading.Event()
        stop.set()
        run_task(self.db, self.config, first, stop_event=stop)
        with self.db.connect() as conn:
            task_row = conn.one("SELECT state,lease_until FROM tasks WHERE id=?", (first["id"],))
        self.assertEqual(task_row["state"], "running")
        self.assertEqual(task_row["lease_until"], 0)
        resumed = claim(self.db)
        self.assertIsNotNone(resumed)
        self.assertEqual(resumed["id"], first["id"])
        self.assertGreater(resumed["epoch"], first["epoch"])
        run_task(self.db, self.config, resumed)
        status = self.client.get("/api/v1/scans/" + scan).json
        self.assertEqual(status["state"], "completed")
        self.assertEqual(status["recorded"], 84)

    def test_database_indexes_and_result_list_projection(self):
        with self.db.connect() as conn:
            indexes = {r["name"] for r in conn.all("SELECT name FROM sqlite_master WHERE type='index'")}
        expected = {
            "runs_state_created", "runs_created", "results_task",
            "review_events_result", "previews_expires", "previews_lookup",
        }
        self.assertTrue(expected <= indexes, f"missing indexes: {expected - indexes}")
        self.assertEqual(
            self.client.post("/api/v1/login", json={"username":"no-such-user","password":"wrong-password-123"}).status_code,
            401,
        )
        scan = self.start("projection")
        finding = self.result(scan, "fail")
        self.assertNotIn("evidence", finding)
        self.assertNotIn("evidence_hash", finding)
        detail = self.client.get("/api/v1/results/" + finding["id"]).json
        self.assertIsNotNone(detail["result"]["evidence"])
        self.assertEqual(detail["rule"]["source"]["clause"], finding["clause"])

    def test_web_asset_management_password_and_key(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        import paramiko
        from scanner.db import decrypt_secret
        from scanner.targets import inventory, load_private_key

        host_key = paramiko.Ed25519Key.from_private_key_file if False else None
        raw_host_key = ed25519.Ed25519PrivateKey.generate()
        ssh_pub = raw_host_key.public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH,
        ).decode("ascii")
        priv_pem = raw_host_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        ).decode("ascii")

        # 1. Create asset with SSH password
        payload = {
            "id": "web-docker-01",
            "label": "Kali 远程 Docker 01",
            "host": "192.168.10.20",
            "port": 22,
            "username": "cis-scan",
            "host_key": ssh_pub,
            "auth_type": "password",
            "secret": "super-secret-ssh-pass",
            "architecture": "x86_64",
            "products": {"docker": {"version": "28.0.0", "roles": ["linux"]}},
        }
        created = self.post("/assets", payload)
        self.assertEqual(created.status_code, 201, created.json)
        self.assertEqual(created.json["source"], "web")
        self.assertEqual(created.json["auth_type"], "password")
        self.assertNotIn("secret", created.json)
        self.assertNotIn("secret_enc", created.json)

        # Non-operator role (approver) cannot create assets
        self.assertEqual(
            self.other.post("/api/v1/assets", json=payload, headers=self.other_headers).status_code,
            403,
        )

        # Verify secret is encrypted in DB and decrypts properly
        loaded = inventory(self.config, db=self.db)["web-docker-01"]
        self.assertNotEqual(loaded["secret_enc"], "super-secret-ssh-pass")
        self.assertEqual(decrypt_secret(self.db.secret, loaded["secret_enc"]), "super-secret-ssh-pass")

        # Preflight scan against Web-managed asset works immediately
        preflight = self.post("/scans/preflight", {
            "targets": ["web-docker-01"],
            "packs": [{"digest": self.checksum, "profiles": ["linux-l1"]}],
        })
        self.assertEqual(preflight.status_code, 200, preflight.json)
        self.assertEqual(preflight.json["targets"], 1)
        self.assertEqual(preflight.json["checks"], 84)

        # 2. Update label without re-entering password keeps existing encrypted secret
        updated = self.client.patch(
            "/api/v1/assets/web-docker-01",
            json={**payload, "label": "更新后的 Docker 01", "secret": ""},
            headers=self.headers,
        )
        self.assertEqual(updated.status_code, 200, updated.json)
        self.assertEqual(updated.json["label"], "更新后的 Docker 01")
        loaded_after = inventory(self.config, db=self.db)["web-docker-01"]
        self.assertEqual(decrypt_secret(self.db.secret, loaded_after["secret_enc"]), "super-secret-ssh-pass")

        # 3. Switch to SSH private key auth + su root escalation
        # su without root password must fail
        su_missing = self.client.patch(
            "/api/v1/assets/web-docker-01",
            json={**payload, "auth_type": "key", "secret": priv_pem, "privilege_mode": "su", "privilege_secret": ""},
            headers=self.headers,
        )
        self.assertEqual(su_missing.status_code, 422)
        self.assertEqual(su_missing.json["error"], "ASSET_PRIVILEGE_SECRET_REQUIRED")

        key_update = self.client.patch(
            "/api/v1/assets/web-docker-01",
            json={**payload, "auth_type": "key", "secret": priv_pem, "privilege_mode": "su", "privilege_secret": "root-pass-123"},
            headers=self.headers,
        )
        self.assertEqual(key_update.status_code, 200, key_update.json)
        self.assertEqual(key_update.json["auth_type"], "key")
        self.assertEqual(key_update.json["privilege_mode"], "su")
        self.assertTrue(key_update.json["has_privilege_secret"])
        self.assertNotIn("privilege_secret", key_update.json)
        self.assertNotIn("privilege_secret_enc", key_update.json)
        loaded_key = inventory(self.config, db=self.db)["web-docker-01"]
        parsed_pkey = load_private_key(decrypt_secret(self.db.secret, loaded_key["secret_enc"]))
        self.assertIsInstance(parsed_pkey, paramiko.Ed25519Key)
        self.assertEqual(decrypt_secret(self.db.secret, loaded_key["privilege_secret_enc"]), "root-pass-123")

        # 3b. Switch to sudo mode with password, then passwordless sudo
        sudo_update = self.client.patch(
            "/api/v1/assets/web-docker-01",
            json={**payload, "auth_type": "key", "secret": "", "privilege_mode": "sudo", "privilege_secret": "sudo-pass-456"},
            headers=self.headers,
        )
        self.assertEqual(sudo_update.status_code, 200, sudo_update.json)
        self.assertEqual(sudo_update.json["privilege_mode"], "sudo")
        self.assertEqual(
            decrypt_secret(self.db.secret, inventory(self.config, db=self.db)["web-docker-01"]["privilege_secret_enc"]),
            "sudo-pass-456",
        )

        # 4. Cleanup endpoint: demo asset rejected, non-operator forbidden, mocked SSH cleanup succeeds & audits
        from unittest.mock import patch
        from scanner.targets import SSHCollector, TransportFailure

        self.assertEqual(self.post("/assets/demo-docker/cleanup", {}).status_code, 422)
        self.assertEqual(
            self.other.post("/api/v1/assets/web-docker-01/cleanup", json={}, headers=self.other_headers).status_code,
            403,
        )
        with patch.object(SSHCollector, "connect", return_value=object()), patch.object(
            SSHCollector, "_run_shell_command",
            return_value=(b"CIS_CLEANUP_OK|REMOVED: /opt/cis-scanner /etc/cis-scanner|FAILED:\n", 0),
        ):
            cleaned = self.post("/assets/web-docker-01/cleanup", {})
            self.assertEqual(cleaned.status_code, 200, cleaned.json)
            self.assertEqual(cleaned.json, {
                "ok": True, "removed": ["/opt/cis-scanner", "/etc/cis-scanner"], "already_clean": False,
            })
        with self.db.connect() as conn:
            audit_row = conn.one("SELECT action,details FROM audit_events WHERE action='asset.cleanup' ORDER BY position DESC LIMIT 1")
        self.assertIsNotNone(audit_row)
        self.assertIn("web-docker-01", audit_row["details"])

        # Permission denied / ForceCommand detection
        with patch.object(SSHCollector, "connect", return_value=object()), patch.object(
            SSHCollector, "_run_shell_command",
            return_value=(b"CIS_CLEANUP_OK|REMOVED:|FAILED: /opt/cis-scanner\n", 0),
        ):
            denied = self.post("/assets/web-docker-01/cleanup", {})
            self.assertEqual(denied.status_code, 422)
            self.assertEqual(denied.json["error"], "CLEANUP_PERMISSION_DENIED")

        with patch.object(SSHCollector, "connect", return_value=object()), patch.object(
            SSHCollector, "_run_shell_command",
            return_value=(b'{"status":"error","observed":[],"reason":"REQUEST_SIZE_INVALID"}\n', 0),
        ):
            blocked = self.post("/assets/web-docker-01/cleanup", {})
            self.assertEqual(blocked.status_code, 422)
            self.assertEqual(blocked.json["error"], "CLEANUP_BLOCKED_BY_FORCE_COMMAND")

        # 5. Delete Web-managed asset
        deleted = self.client.delete("/api/v1/assets/web-docker-01", headers=self.headers)
        self.assertEqual(deleted.status_code, 200)
        self.assertNotIn("web-docker-01", inventory(self.config, db=self.db))

        # 6. Legacy Docker 18.03: blocked in strict mode, allowed with warning in compatible mode
        legacy_payload = {
            **payload,
            "id": "legacy-docker-1803",
            "label": "Legacy Docker 18.03",
            "products": {"docker": {"version": "18.03.1", "roles": ["linux"]}},
        }
        self.assertEqual(self.post("/assets", legacy_payload).status_code, 201)
        strict_pf = self.post("/scans/preflight", {
            "targets": ["legacy-docker-1803"],
            "packs": [{"digest": self.checksum, "profiles": ["linux-l1"]}],
            "compatibility_mode": "strict",
        })
        self.assertEqual(strict_pf.status_code, 200)
        self.assertEqual(strict_pf.json["targets"], 0)
        self.assertEqual(strict_pf.json["matrix"][0]["reason"], "DOCKER_VERSION_MISMATCH")

        compat_pf = self.post("/scans/preflight", {
            "targets": ["legacy-docker-1803"],
            "packs": [{"digest": self.checksum, "profiles": ["linux-l1"]}],
            "compatibility_mode": "compatible",
        })
        self.assertEqual(compat_pf.status_code, 200)
        self.assertEqual(compat_pf.json["targets"], 1)
        self.assertEqual(compat_pf.json["checks"], 84)
        self.assertTrue(compat_pf.json["matrix"][0]["compatible"])
        self.assertEqual(compat_pf.json["matrix"][0]["warning"], "DOCKER_VERSION_MISMATCH")

        compat_run = self.post("/scans", {
            "targets": ["legacy-docker-1803"],
            "packs": [{"digest": self.checksum, "profiles": ["linux-l1"]}],
            "compatibility_mode": "compatible",
        }, {"Idempotency-Key": "legacy-compat-run"})
        self.assertEqual(compat_run.status_code, 202, compat_run.json)
        status = self.client.get("/api/v1/scans/" + compat_run.json["scan_id"]).json
        self.assertEqual(status["compatibility_mode"], "compatible")

    def test_collector_auto_deploy_script_and_states(self):
        import ast
        from scanner.targets import SSHCollector, TransportFailure, _DEPLOY_PY, _build_deploy_script

        # Verify embedded Python bootstrap compiles cleanly and script stays compact
        ast.parse(_DEPLOY_PY)
        script = _build_deploy_script("192.168.110.149")
        self.assertIn("CIS_DEPLOY_NO_PYTHON3", script)
        self.assertLess(len(script), 32000)

        # Verify docker.cis_check observation passes assess() evidence allowlist including command/output
        from scanner.collector import _docker_na, _docker_result
        _, v12 = document_pack((self.pack_folder / "cis-docker-v1.2.0.zip").read_bytes())
        probe = v12["rules"]["2.5"]["implementation"]["probe"]
        verdict, _, ev = assess(probe, _docker_result("daemon.not_aufs", True, "driver:overlay2", 0, 1,
                                                      "docker info --format '{{.Driver}}'", "Storage Driver: overlay2"))
        self.assertEqual(verdict, "pass")
        self.assertEqual(ev[0]["command"], "docker info --format '{{.Driver}}'")
        self.assertEqual(ev[0]["output"], "Storage Driver: overlay2")
        self.assertEqual(assess(probe, _docker_result("daemon.not_aufs", False, "driver:aufs", 1, 1))[0], "fail")
        na_v, _, na_ev = assess(probe, _docker_na("daemon.tls_configured", "ps -ef | grep dockerd", "No tcp:// listener"))
        self.assertEqual(na_v, "not_applicable")
        self.assertEqual(na_ev[0]["output"], "No tcp:// listener")

        asset = {"id": "192.168.110.149", "privilege_mode": "sudo"}
        collector = SSHCollector(asset, self.config["credentials"], secret_key=self.config["key"])
        # 1. Normal auto-deploy success caches _collector_ready
        calls = []
        collector._run_shell_command = lambda s, timeout=15: (calls.append(s) or b"CIS_DEPLOY_OK\n", 0)
        collector.ensure_collector()
        collector.ensure_collector()
        self.assertTrue(collector._collector_ready)
        self.assertEqual(len(calls), 1)

        # 2. ForceCommand-locked target is accepted without error
        collector._collector_ready = False
        collector._run_shell_command = lambda s, timeout=15: (b'{"status":"error","reason":"REQUEST_SIZE_INVALID"}\n', 0)
        collector.ensure_collector()
        self.assertTrue(collector._collector_ready)

        # 3. Missing python3 on target reports TARGET_PYTHON3_MISSING
        collector._collector_ready = False
        collector._run_shell_command = lambda s, timeout=15: (b"CIS_DEPLOY_NO_PYTHON3\n", 0)
        with self.assertRaises(TransportFailure) as ctx:
            collector.ensure_collector()
        self.assertEqual(str(ctx.exception), "TARGET_PYTHON3_MISSING")

        # 4. Failed privilege escalation during deploy reports PRIVILEGE_ESCALATION_FAILED
        collector._collector_ready = False
        collector._run_shell_command = lambda s, timeout=15: (b"", 1)
        with self.assertRaises(TransportFailure) as ctx2:
            collector.ensure_collector()
        self.assertEqual(str(ctx2.exception), "PRIVILEGE_ESCALATION_FAILED")


if __name__ == "__main__":
    unittest.main()
