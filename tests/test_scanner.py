"""Exercise pack validation, scan recovery, and reviewer workflows against an isolated database."""

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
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
        self.assertEqual(preflight.json["checks"], 78)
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
            self.assertEqual(row["recorded"], 78)
        return scan

    def result(self, scan, verdict):
        rows = self.client.get(f"/api/v1/scans/{scan}/results?verdict={verdict}").json["rows"]
        return rows[0]

    def test_packs_and_profiles(self):
        expected = {"cis-docker-v1.8.0.zip":118, "cis-docker-v1.9.0.zip":117,
                    "cis-kubernetes-v2.0.0.zip":131, "cis-ubuntu-22.04-lts-v3.0.0.zip":306}
        self.assertEqual({p.name for p in self.pack_folder.glob("*.zip")}, expected.keys())
        for name, total in expected.items():
            _, content = document_pack((self.pack_folder / name).read_bytes())
            self.assertEqual(len(content["rules"]), total)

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
        self.assertEqual(row["coverage"], {"not_executed":78})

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


if __name__ == "__main__":
    unittest.main()
