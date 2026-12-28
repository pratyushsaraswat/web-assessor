"""Runs the checks and turns each outcome into one result."""
from .checks import CHECKS, Inconclusive, find_values
from .client import Client, OutOfScope, RequestFailed


class Scan:
    """One scan with its own public, analyst and admin sessions."""

    def __init__(self, config):
        self.config = config
        self.public = Client(config.origin, config.timeout)
        self.clients = [self.public]
        self.logins = {}  # role -> result or exception, so we log in only once

    def login(self, role):
        """Return (client, login reply), or raise if login is not verified."""
        if role not in self.logins:
            try:
                self.logins[role] = self._login(role)
            except (Inconclusive, OutOfScope, RequestFailed) as error:
                self.logins[role] = error
        outcome = self.logins[role]
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def _login(self, role):
        config = self.config
        username = getattr(config, f"{role}_username")
        password = getattr(config, f"{role}_password")
        if not username or not password:
            raise Inconclusive(f"No {role} username and password were given.")

        client = Client(config.origin, config.timeout)
        self.clients.append(client)
        reply = client.post(config.login_path, {
            config.username_field: username,
            config.password_field: password,
        })
        # HTTP 200 is not proof: the lab also returns 200 for a wrong password.
        if config.success_field and True not in find_values(reply, config.success_field):
            raise Inconclusive(f"The {role} login was not successful.", f"Login: HTTP {reply.status}")
        self.verify_session(client, role)
        return client, reply

    def verify_session(self, client, role):
        """Ask the target who we are and compare it with the expected role."""
        config = self.config
        reply = client.get(config.verify_path)
        expected = getattr(config, f"{role}_role")
        if reply.status != 200 or expected not in find_values(reply, config.role_field):
            raise Inconclusive(f"The {role} session could not be verified.",
                               f"Session verification: HTTP {reply.status}")

    def redact(self, text):
        """Remove passwords and cookie values, in case the target echoes them."""
        secrets = [self.config.analyst_password, self.config.admin_password]
        for client in self.clients:
            secrets += [cookie.value for cookie in client.session.cookies]
        for secret in filter(None, secrets):
            text = text.replace(secret, "[redacted]")
        return text[:500]


def run_check(check, scan):
    """Run one check. A problem here never stops the other checks."""
    try:
        status, evidence, explanation = check.run(scan)
    except Inconclusive as problem:
        status, evidence, explanation = "inconclusive", problem.evidence, problem.explanation
    except OutOfScope as problem:
        status, evidence, explanation = "inconclusive", "", f"{problem}."
    except RequestFailed as problem:
        status, evidence, explanation = "error", "", f"{problem}."
    except Exception as problem:
        status, evidence, explanation = "error", "", f"Scanner error ({type(problem).__name__})."

    result = {
        "check_id": check.id,
        "title": check.title,
        "resource": getattr(scan.config, check.path_setting),
        "auth_context": check.auth_context,
        "status": status,
        "evidence": scan.redact(evidence),
        "explanation": explanation,
        "remediation": "",
    }
    if status == "fail":
        result["remediation"] = check.remediation
        result["severity"] = check.severity
        result["rationale"] = check.rationale
    return result


def run_scan(config, results):
    """Add one result per check to `results`, then return the scan status."""
    scan = Scan(config)
    for check in CHECKS:
        if config.mode == "full" or check.auth_context == "public":
            results.append(run_check(check, scan))
    return scan_status(results)


def scan_status(results):
    gaps = [r for r in results if r["status"] in ("inconclusive", "error")]
    if not gaps:
        return "completed"
    return "failed" if len(gaps) == len(results) else "partial"
