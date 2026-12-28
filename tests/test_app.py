"""Web pages, JSON API and reports."""
import csv
import io
import time
import unittest

from app import app, scans
from scanner.reports import make_csv
from tests.helpers import start_lab

EVIL_SCAN = {
    "scan_id": "evil", "target": "http://127.0.0.1", "mode": "public", "status": "completed",
    "results": [{"check_id": "WEB-002", "title": "t", "resource": "/", "auth_context": "public",
                 "status": "fail", "evidence": "=1+1", "explanation": "<script>alert(1)</script>",
                 "remediation": "", "severity": "low", "rationale": " @SUM(A1)"}],
}


class AppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = start_lab(cls, "mixed")

    def setUp(self):
        self.web = app.test_client()

    def wait(self, scan_id):
        for _ in range(100):
            data = self.web.get(f"/api/scans/{scan_id}").get_json()
            if data["status"] != "running":
                return data
            time.sleep(0.1)
        self.fail("The scan did not finish")

    def test_form_scan_and_reports_show_the_same_data(self):
        reply = self.web.post("/scans", data={"origin": self.lab, "analyst_password": "analyst-lab",
                                              "admin_password": "admin-lab"})
        self.assertEqual(reply.status_code, 302)
        scan_id = reply.location.split("/")[-1]
        data = self.wait(scan_id)
        self.assertEqual(data["status"], "completed")

        rows = list(csv.DictReader(io.StringIO(self.web.get(f"/scans/{scan_id}/report.csv").text)))
        html = self.web.get(f"/scans/{scan_id}/report.html").text
        page = self.web.get(f"/scans/{scan_id}").text
        self.assertEqual(len(rows), 8)
        for row, result in zip(rows, data["results"]):
            for key, value in result.items():
                self.assertEqual(row[key], value)
            self.assertIn(result["check_id"], html)
        for text in (str(data), str(rows), html, page):
            self.assertNotIn("analyst-lab", text)
            self.assertNotIn("admin-lab", text)

    def test_api_can_start_a_scan(self):
        reply = self.web.post("/api/scans", json={"origin": self.lab, "mode": "public"})
        self.assertEqual(reply.status_code, 202)
        self.assertEqual(len(self.wait(reply.get_json()["scan_id"])["results"]), 4)

    def test_bad_requests(self):
        self.assertEqual(self.web.post("/scans", data={"origin": "http://example.com"}).status_code, 400)
        self.assertEqual(self.web.post("/api/scans", json={"unknown": "x"}).status_code, 400)
        self.assertEqual(self.web.post("/api/scans", json=[]).status_code, 400)
        self.assertEqual(self.web.get("/api/scans/none").status_code, 404)

    def test_html_is_escaped(self):
        scans["evil"] = EVIL_SCAN
        self.addCleanup(scans.pop, "evil")
        for url in ("/scans/evil", "/scans/evil/report.html"):
            html = self.web.get(url).text
            self.assertNotIn("<script>", html)
            self.assertIn("&lt;script&gt;", html)

    def test_csv_formulas_are_disabled(self):
        row = next(csv.DictReader(io.StringIO(make_csv(EVIL_SCAN))))
        self.assertEqual(row["evidence"], "'=1+1")
        self.assertEqual(row["rationale"], "' @SUM(A1)")
