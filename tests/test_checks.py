"""Edge cases, using a fake site with custom responses."""
import json
import time
import unittest

from scanner.config import Config
from tests.helpers import HTML, scan, start_fake_site

LOGIN_OK = json.dumps({"authenticated": True})
PROFILE = json.dumps({"profile": "Synthetic profile"})
RECORD = json.dumps({"admin_record": "Synthetic record"})


class PublicCheckTests(unittest.TestCase):
    def check(self, check_id, path, status, headers=(), body="{}"):
        origin, _ = start_fake_site(self, {path: (status, headers, body)})
        return scan(origin, mode="public")[1][check_id]["status"]

    def test_framing_headers(self):
        csp, xfo = "Content-Security-Policy", "X-Frame-Options"
        cases = [
            ([(csp, "default-src 'self'; frame-ancestors 'self'")], "pass"),
            ([(csp, "frame-ancestors https://partner.example")], "pass"),
            ([(csp, "frame-ancestors *"), (csp, "frame-ancestors 'none'")], "pass"),
            ([(csp, "frame-ancestors *")], "fail"),
            ([(csp, "default-src 'none'")], "fail"),
            ([(csp + "-Report-Only", "frame-ancestors 'none'")], "fail"),
            ([(xfo, "sameorigin")], "pass"),
            ([(xfo, "ALLOW-FROM https://partner.example")], "fail"),
            ([], "fail"),
        ]
        for headers, expected in cases:
            with self.subTest(headers):
                self.assertEqual(self.check("WEB-001", "/catalog", 200, [HTML, *headers]), expected)

    def test_open_csp_overrides_x_frame_options(self):
        """README decision: frame-ancestors * wins over X-Frame-Options: DENY."""
        headers = [HTML, ("Content-Security-Policy", "frame-ancestors *"), ("X-Frame-Options", "DENY")]
        self.assertEqual(self.check("WEB-001", "/catalog", 200, headers), "fail")

    def test_framing_not_applicable_to_json(self):
        headers = [("Content-Type", "application/json")]
        self.assertEqual(self.check("WEB-001", "/catalog", 200, headers), "not_applicable")

    def test_nosniff(self):
        for headers, expected in [([("X-Content-Type-Options", "NoSniff")], "pass"),
                                  ([("X-Content-Type-Options", "sniff")], "fail"), ([], "fail")]:
            with self.subTest(headers):
                self.assertEqual(self.check("WEB-002", "/catalog", 200, headers), expected)

    def test_authentication(self):
        cases = [(200, PROFILE, "fail"), (401, "{}", "pass"), (403, "{}", "pass"),
                 (401, PROFILE, "fail"),  # denied by status, but the data leaked
                 (200, "Please log in to see your profile", "inconclusive"),
                 (404, "{}", "inconclusive"), (500, "{}", "inconclusive")]
        for status, body, expected in cases:
            with self.subTest(status=status, body=body):
                self.assertEqual(self.check("WEB-005", "/private/profile", status, body=body), expected)

    def test_redirect_to_login(self):
        redirect = [("Location", "/login")]
        self.assertEqual(self.check("WEB-005", "/private/profile", 302, redirect), "pass")
        # The redirect itself may carry the protected data.
        self.assertEqual(self.check("WEB-005", "/private/profile", 302, redirect, PROFILE), "fail")

    def test_diagnostics(self):
        cases = [(500, '{"debug_trace": "x"}', "fail"), (200, '{"error": {"debug_trace": ""}}', "fail"),
                 (500, '{"error": "internal_error"}', "pass"), (500, "<h1>Error</h1>", "pass"),
                 (500, "<p>debug_trace: x</p>", "inconclusive"), (200, "{}", "inconclusive")]
        for status, body, expected in cases:
            with self.subTest(status=status, body=body):
                self.assertEqual(self.check("WEB-008", "/diagnostics", status, body=body), expected)


class SessionCheckTests(unittest.TestCase):
    def full_scan(self, cookies=("lab_session=secret-token",), admin=RECORD, analyst=(403, "{}"), extra=None):
        """Scan a fake site that remembers the user in a simple 'user' cookie."""
        def user(request):
            return "admin" if "user=admin" in request.headers.get("Cookie", "") else "analyst"

        def login(request):
            name = "admin" if "username=admin" in request.form else "analyst"
            return 200, [("Set-Cookie", c) for c in (*cookies, f"user={name}")], LOGIN_OK

        def whoami(request):
            return 200, [], json.dumps({"role": user(request)})

        def admin_page(request):
            status, body = (200, admin) if user(request) == "admin" else analyst
            return status, [], body

        routes = {"/login": login, "/whoami": whoami, "/admin": admin_page,
                  "/private/profile": (200, [], PROFILE), **(extra or {})}
        return scan(start_fake_site(self, routes)[0])[1]

    def test_cookie_attributes(self):
        cases = [
            (["lab_session=x; HttpOnly; SameSite=Strict"], "pass", "pass"),
            (["lab_session=x; httponly; samesite=lax; Secure"], "pass", "pass"),
            (["lab_session=x; SameSite=None"], "fail", "fail"),
            (["lab_session=x; Path=/HttpOnly"], "fail", "fail"),
            # Another cookie must not hide the problem.
            (["lab_session=x", "theme=dark; HttpOnly; SameSite=Lax"], "fail", "fail"),
            (["theme=dark; HttpOnly; SameSite=Lax"], "inconclusive", "inconclusive"),
        ]
        for cookies, http_only, same_site in cases:
            with self.subTest(cookies):
                results = self.full_scan(cookies)
                self.assertEqual(results["WEB-003"]["status"], http_only)
                self.assertEqual(results["WEB-004"]["status"], same_site)

    def test_role_check(self):
        cases = [(RECORD, (200, RECORD), "fail"), (RECORD, (403, "{}"), "pass"),
                 (RECORD, (404, "{}"), "pass"), (RECORD, (200, "{}"), "inconclusive"),
                 (RECORD, (200, '{"admin_record": "other"}'), "inconclusive"),
                 ("{}", (200, RECORD), "inconclusive")]
        for admin, analyst, expected in cases:
            with self.subTest(admin=admin, analyst=analyst):
                results = self.full_scan(admin=admin, analyst=analyst)
                self.assertEqual(results["WEB-006"]["status"], expected)

    def test_caching(self):
        for value, expected in [("private, No-Store", "pass"), ("no-cache", "fail")]:
            with self.subTest(value):
                page = (200, [("Cache-Control", value)], PROFILE)
                results = self.full_scan(extra={"/private/profile": page})
                self.assertEqual(results["WEB-007"]["status"], expected)

    def test_echoed_session_token_is_redacted(self):
        page = (200, [("Cache-Control", "private, secret-token")], PROFILE)
        evidence = self.full_scan(extra={"/private/profile": page})["WEB-007"]["evidence"]
        self.assertIn("[redacted]", evidence)
        self.assertNotIn("secret-token", evidence)


class RequestTests(unittest.TestCase):
    def test_timeout_keeps_other_results(self):
        def slow(request):
            time.sleep(0.8)
            return 500, [], "{}"

        origin, _ = start_fake_site(self, {
            "/catalog": (200, [HTML, ("X-Frame-Options", "DENY")], "ok"),
            "/private/profile": (401, [], "{}"),
            "/diagnostics": slow,
        })
        status, results = scan(origin, mode="public", timeout=0.3)
        self.assertEqual(status, "partial")
        self.assertEqual(results["WEB-008"]["status"], "error")
        self.assertEqual(results["WEB-001"]["status"], "pass")
        self.assertEqual(results["WEB-005"]["status"], "pass")

    def test_unreachable_target_fails_the_scan(self):
        # Port 1 on loopback has no server.
        status, results = scan("http://127.0.0.1:1", timeout=0.5)
        self.assertEqual(status, "failed")
        self.assertEqual(len(results), 8)
        self.assertEqual({r["status"] for r in results.values()}, {"error"})

    def test_redirect_to_other_origin_is_never_requested(self):
        other, seen_by_other = start_fake_site(self, {})
        host = other.removeprefix("http://")
        for location in (other + "/x", f"//{host}/x", f"http://{host}\\@127.0.0.1/x"):
            with self.subTest(location):
                origin, _ = start_fake_site(self, {"/catalog": (302, [("Location", location)], "")})
                _, results = scan(origin, mode="public")
                self.assertEqual(results["WEB-001"]["status"], "inconclusive")
        self.assertEqual(seen_by_other, [])

    def test_same_origin_redirect_is_followed(self):
        origin, _ = start_fake_site(self, {
            "/catalog": (302, [("Location", "/new")], ""),
            "/new": (200, [HTML, ("X-Frame-Options", "DENY")], "ok"),
        })
        self.assertEqual(scan(origin, mode="public")[1]["WEB-001"]["status"], "pass")

    def test_redirect_loop_is_an_error(self):
        origin, _ = start_fake_site(self, {"/catalog": (302, [("Location", "/catalog")], "")})
        self.assertEqual(scan(origin, mode="public")[1]["WEB-001"]["status"], "error")

    def test_bad_settings_are_rejected(self):
        for settings in [{"origin": "http://example.com"}, {"origin": "ftp://127.0.0.1"},
                         {"origin": "http://user@127.0.0.1"}, {"admin_path": "//example.com"},
                         {"mode": "other"}, {"timeout": "abc"}, {"timeout": 0}]:
            with self.subTest(settings), self.assertRaises(ValueError):
                Config(**settings)
