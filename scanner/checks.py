"""The eight security checks.

Each check returns (status, evidence, explanation). It raises Inconclusive
when the evidence is not good enough to say pass or fail.
"""
import json
from dataclasses import dataclass
from typing import Callable

PASS, FAIL, NOT_APPLICABLE = "pass", "fail", "not_applicable"


class Inconclusive(Exception):
    def __init__(self, explanation, evidence=""):
        super().__init__(explanation)
        self.explanation = explanation
        self.evidence = evidence


# ---------- Helpers ----------

def find_values(reply, field_name):
    """Return every value stored under field_name, at any depth, in a JSON reply."""
    def search(data):
        if isinstance(data, dict):
            for key, value in data.items():
                if key == field_name:
                    yield value
                yield from search(value)
        elif isinstance(data, list):
            for item in data:
                yield from search(item)

    try:
        return list(search(json.loads(reply.body)))
    except ValueError:  # not JSON
        return []


def find_records(reply, field_name):
    """Like find_values, but ignores empty values such as null."""
    return [value for value in find_values(reply, field_name) if value]


def sent_to_login(reply, config):
    login_path = config.login_path.split("?")[0]
    return any(hop.path == login_path for hop in reply.hops[1:])


def get_page(client, path, config):
    """Fetch a page that must load normally before it can be judged."""
    reply = client.get(path)
    if sent_to_login(reply, config):
        raise Inconclusive("The page redirected to login, so it was not assessed.",
                           "Redirected to login")
    if reply.status == 404:
        raise Inconclusive("The resource is missing. This is a gap in coverage.", "HTTP 404")
    if not 200 <= reply.status < 300:
        raise Inconclusive("The page did not load normally, so it was not assessed.",
                           f"HTTP {reply.status}")
    return reply


def session_cookie_attributes(scan):
    """Return the session cookie's attributes, without its secret value."""
    name = scan.config.session_cookie
    _, login_reply = scan.login("analyst")
    found = None
    for hop in login_reply.hops:
        for header in hop.headers.getlist("Set-Cookie"):
            first, *rest = header.split(";")
            if first.split("=")[0].strip() == name:
                found = rest  # browsers keep the last one
    if found is None:
        raise Inconclusive(f"Login worked but did not set the cookie {name}.")

    attributes = {}
    for part in found:
        key, _, value = part.partition("=")
        attributes[key.strip().lower()] = value.strip()
    return attributes


# ---------- Checks ----------

def check_framing(scan):
    config = scan.config
    reply = get_page(scan.public, config.catalog_path, config)
    content_type = reply.headers.get("Content-Type", "")
    if content_type and "html" not in content_type.lower():
        return NOT_APPLICABLE, f"Content-Type: {content_type}", "Framing rules apply to HTML pages."

    limits = " Limit: this reads headers on one page only; it does not test other pages or try a real attack."

    # A page can send several policies. Each one is enforced.
    policies = []
    for policy in ",".join(reply.headers.getlist("Content-Security-Policy")).split(","):
        for directive in policy.split(";"):
            words = directive.lower().split()
            if words and words[0] == "frame-ancestors":
                policies.append(words[1:])
                break  # browsers ignore repeats inside one policy

    if policies:
        # Browsers ignore X-Frame-Options when frame-ancestors exists.
        evidence = "; ".join("frame-ancestors " + " ".join(p) for p in policies)
        allows_everyone = {"*", "http:", "https:", "http://*", "https://*"}
        if any(not allows_everyone.intersection(p) for p in policies):
            return PASS, evidence, "An enforced CSP limits who can frame the page." + limits
        return FAIL, evidence, (
            "frame-ancestors allows any site, and browsers then ignore X-Frame-Options." + limits)

    value = ", ".join(reply.headers.getlist("X-Frame-Options"))
    options = {v.strip().upper() for v in value.split(",")}
    if options <= {"DENY", "SAMEORIGIN"}:
        return PASS, f"X-Frame-Options: {value}", "X-Frame-Options limits framing." + limits
    evidence = f"X-Frame-Options: {value}" if value else "No enforced framing policy"
    return FAIL, evidence, "No effective framing protection was found." + limits


def check_nosniff(scan):
    reply = get_page(scan.public, scan.config.catalog_path, scan.config)
    value = reply.headers.get("X-Content-Type-Options", "")
    if value.split(",")[0].strip().lower() == "nosniff":
        return PASS, value, "Required header present."
    return FAIL, value or "Header absent", "X-Content-Type-Options is not nosniff."


def check_cookie_httponly(scan):
    attributes = session_cookie_attributes(scan)
    name = scan.config.session_cookie
    if "httponly" in attributes:
        return PASS, f"{name}: HttpOnly present", "JavaScript cannot read the session cookie."
    return FAIL, f"{name}: HttpOnly absent", "JavaScript can read the session cookie."


def check_cookie_samesite(scan):
    value = session_cookie_attributes(scan).get("samesite", "")
    evidence = f"{scan.config.session_cookie}: SameSite={value or '(absent)'}"
    limits = (" Limit: SameSite reduces cross-site request forgery but does not replace CSRF tokens."
              " Lax still sends the cookie on top-level links, and sibling subdomains count as same-site.")
    if value.lower() in ("lax", "strict"):
        return PASS, evidence, "The cookie follows the lab policy." + limits
    return FAIL, evidence, "The lab policy needs an explicit SameSite=Lax or Strict." + limits


def check_authentication(scan):
    config = scan.config
    reply = scan.public.get(config.profile_path)
    evidence = f"HTTP {reply.status} without a session"
    # Look at the content first: a 401 or redirect can still leak the record.
    if any(find_records(hop, config.profile_field) for hop in reply.hops):
        return FAIL, evidence + f"; field '{config.profile_field}' returned", (
            "The protected profile was returned without login.")
    if reply.status in (401, 403):
        return PASS, evidence, "Access without a session was denied."
    if sent_to_login(reply, config):
        return PASS, evidence + "; redirected to login", "Access without a session was sent to login."
    if reply.status == 404:
        raise Inconclusive("The resource is missing. This is a gap in coverage.", evidence)
    raise Inconclusive("The response shows neither a denial nor the protected profile.", evidence)


def check_role(scan):
    config = scan.config
    # First prove that the record exists and the administrator can read it.
    admin, _ = scan.login("admin")
    admin_records = find_records(get_page(admin, config.admin_path, config), config.admin_field)
    if not admin_records:
        raise Inconclusive("The administrator did not receive the record, so there is nothing to compare.",
                           f"Admin: field '{config.admin_field}' absent")

    analyst, _ = scan.login("analyst")
    reply = analyst.get(config.admin_path)
    evidence = f"Admin: record received; analyst: HTTP {reply.status}"
    analyst_records = [r for hop in reply.hops for r in find_records(hop, config.admin_field)]
    if any(record in admin_records for record in analyst_records):
        return FAIL, evidence + ", same record received", "The analyst can read the administrator's record."
    if analyst_records:
        raise Inconclusive("The analyst received a different record. Review it by hand.", evidence)
    # 404 counts here because the administrator proved that the page exists.
    if reply.status in (401, 403, 404) or sent_to_login(reply, config):
        scan.verify_session(analyst, "analyst")  # was it the role, or an expired session?
        return PASS, evidence + ", denied", "Only the administrator can read the record."
    raise Inconclusive("The analyst response shows neither a denial nor the record.", evidence)


def check_caching(scan):
    config = scan.config
    analyst, _ = scan.login("analyst")
    reply = get_page(analyst, config.profile_path, config)
    if not find_records(reply, config.profile_field):
        raise Inconclusive("The response did not contain the protected profile.",
                           f"HTTP {reply.status}; field '{config.profile_field}' absent")
    value = ", ".join(reply.headers.getlist("Cache-Control"))
    if "no-store" in [v.strip().lower() for v in value.split(",")]:
        return PASS, f"Cache-Control: {value}", "The sensitive response must not be stored."
    return FAIL, f"Cache-Control: {value or '(absent)'}", "The sensitive response has no no-store rule."


def check_diagnostics(scan):
    field_name = scan.config.debug_field
    reply = scan.public.get(scan.config.diagnostics_path)
    evidence = f"HTTP {reply.status}"
    if any(find_values(hop, field_name) for hop in reply.hops):
        return FAIL, evidence + f"; field '{field_name}' present", "The error response exposes debug details."
    if field_name in reply.body:
        raise Inconclusive(f"'{field_name}' appears as text but not as a JSON field. Review it by hand.", evidence)
    if reply.status == 404:
        raise Inconclusive("The resource is missing. This is a gap in coverage.", evidence)
    if reply.status == 400 or reply.status >= 500:
        return PASS, evidence + f"; field '{field_name}' absent", (
            "The error is generic. The HTTP status alone does not prove disclosure.")
    raise Inconclusive("No server error was triggered, so error handling was not assessed.", evidence)


# ---------- Check list: add a new check here ----------

@dataclass
class Check:
    id: str
    title: str
    run: Callable
    path_setting: str  # which Config path the check looks at
    auth_context: str
    severity: str
    rationale: str
    remediation: str


CHECKS = [
    Check("WEB-001", "Framing protection", check_framing, "catalog_path", "public", "medium",
          "Another site could frame the page and trick users into clicking it.",
          "Send Content-Security-Policy: frame-ancestors 'none' (or 'self')."),
    Check("WEB-002", "MIME sniffing protection", check_nosniff, "catalog_path", "public", "low",
          "A browser could guess the wrong content type and run a file as a script.",
          "Send X-Content-Type-Options: nosniff."),
    Check("WEB-003", "Session cookie HttpOnly", check_cookie_httponly, "login_path", "analyst", "medium",
          "If the site also has a script injection bug, the attacker could steal the session.",
          "Add HttpOnly to the session cookie."),
    Check("WEB-004", "Session cookie SameSite", check_cookie_samesite, "login_path", "analyst", "medium",
          "Without an explicit policy, cross-site requests may carry the user's session.",
          "Set SameSite=Lax or SameSite=Strict on the session cookie."),
    Check("WEB-005", "Authentication enforcement", check_authentication, "profile_path", "public", "high",
          "Anyone can read protected data without an account.",
          "Require a valid session on the server before returning the profile."),
    Check("WEB-006", "Role enforcement", check_role, "admin_path", "analyst", "high",
          "A normal user can read data meant only for administrators.",
          "Check the administrator role on the server for every request."),
    Check("WEB-007", "Sensitive response caching", check_caching, "profile_path", "analyst", "medium",
          "A shared browser or proxy could keep a copy of private data.",
          "Send Cache-Control: no-store on sensitive responses."),
    Check("WEB-008", "Diagnostic disclosure", check_diagnostics, "diagnostics_path", "public", "medium",
          "Debug details help an attacker understand the application.",
          "Return a generic error and keep debug details in server logs."),
]
