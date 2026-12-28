"""Scans of the real supplied lab."""
import json
import unittest

from tests.helpers import scan, start_lab


class LabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mixed = start_lab(cls, "mixed")
        cls.secure = start_lab(cls, "secure")

    def test_mixed_lab_has_four_weaknesses(self):
        status, results = scan(self.mixed)
        self.assertEqual(status, "completed")
        failed = [check_id for check_id, r in results.items() if r["status"] == "fail"]
        self.assertEqual(failed, ["WEB-003", "WEB-006", "WEB-007", "WEB-008"])
        self.assertEqual(len(results), 8)
        for check_id in failed:
            self.assertTrue(results[check_id]["severity"])
            self.assertTrue(results[check_id]["rationale"])

    def test_secure_lab_passes_everything(self):
        status, results = scan(self.secure)
        self.assertEqual(status, "completed")
        self.assertEqual({r["status"] for r in results.values()}, {"pass"})
        self.assertEqual(len(results), 8)

    def test_public_mode_runs_four_checks(self):
        status, results = scan(self.mixed, mode="public", analyst_password="", admin_password="")
        self.assertEqual(status, "completed")
        self.assertEqual(list(results), ["WEB-001", "WEB-002", "WEB-005", "WEB-008"])

    def test_failed_analyst_login_is_inconclusive(self):
        status, results = scan(self.mixed, analyst_password="wrong")
        self.assertEqual(status, "partial")
        for check_id in ("WEB-003", "WEB-004", "WEB-006", "WEB-007"):
            self.assertEqual(results[check_id]["status"], "inconclusive")
        self.assertEqual(results["WEB-001"]["status"], "pass")

    def test_failed_admin_login_only_affects_role_check(self):
        status, results = scan(self.mixed, admin_password="wrong")
        self.assertEqual(status, "partial")
        self.assertEqual(results["WEB-006"]["status"], "inconclusive")
        self.assertEqual(results["WEB-007"]["status"], "fail")

    def test_wrong_role_is_not_accepted_as_admin(self):
        # Analyst credentials in the admin slot must not produce a finding.
        _, results = scan(self.mixed, admin_username="analyst", admin_password="analyst-lab")
        self.assertEqual(results["WEB-006"]["status"], "inconclusive")

    def test_missing_resource_makes_scan_partial(self):
        for setting, check_id in [("catalog_path", "WEB-001"), ("profile_path", "WEB-005"),
                                  ("admin_path", "WEB-006"), ("diagnostics_path", "WEB-008")]:
            with self.subTest(setting):
                status, results = scan(self.mixed, **{setting: "/missing"})
                self.assertEqual(status, "partial")
                self.assertEqual(results[check_id]["status"], "inconclusive")
                self.assertEqual(results["WEB-003"]["status"], "fail")

    def test_passwords_are_not_in_results(self):
        text = json.dumps(scan(self.mixed))
        self.assertNotIn("analyst-lab", text)
        self.assertNotIn("admin-lab", text)
