"""Scan settings. Every path, field name and account can be changed."""
from dataclasses import dataclass, field, fields
from urllib.parse import urlsplit

# The brief only authorizes testing on your own machine.
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}


@dataclass
class Config:
    origin: str = "http://127.0.0.1:8081"
    mode: str = "full"  # "public" or "full"
    timeout: float = 5.0

    # Pages to check
    catalog_path: str = "/catalog"
    profile_path: str = "/private/profile"
    admin_path: str = "/admin"
    diagnostics_path: str = "/diagnostics"

    # JSON fields that prove what a page returned
    profile_field: str = "profile"
    admin_field: str = "admin_record"
    debug_field: str = "debug_trace"

    # Login and session verification
    login_path: str = "/login"
    username_field: str = "username"
    password_field: str = "password"
    success_field: str = "authenticated"  # empty = rely on verify_path only
    session_cookie: str = "lab_session"
    verify_path: str = "/whoami"
    role_field: str = "role"

    # Accounts (repr=False keeps passwords out of logs)
    analyst_role: str = "analyst"
    analyst_username: str = "analyst"
    analyst_password: str = field(default="", repr=False)
    admin_role: str = "admin"
    admin_username: str = "admin"
    admin_password: str = field(default="", repr=False)

    def __post_init__(self):
        """Reject bad settings before any request is sent."""
        for item in fields(self):
            value = getattr(self, item.name)
            if item.name != "timeout" and not isinstance(value, str):
                raise ValueError(f"{item.name} must be text")
            if item.name.endswith("_path") and (
                not value.startswith("/") or value.startswith("//")
            ):
                raise ValueError(f"{item.name} must start with a single /")

        if self.mode not in ("public", "full"):
            raise ValueError("mode must be public or full")
        try:
            self.timeout = float(self.timeout)
        except (TypeError, ValueError):
            raise ValueError("timeout must be a number") from None
        if not 0.1 <= self.timeout <= 60:
            raise ValueError("timeout must be between 0.1 and 60 seconds")

        parts = urlsplit(self.origin)
        if parts.path not in ("", "/") or parts.query or parts.fragment or "@" in parts.netloc:
            raise ValueError("origin must look like http://127.0.0.1:8081")
        if get_origin(self.origin)[1] not in ALLOWED_HOSTS:
            raise ValueError("origin is not authorized: only loopback targets are allowed")


def get_origin(url):
    """Return (scheme, host, port). Two URLs share an origin if these match."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("origin must be an http or https URL")
    default_port = 443 if parts.scheme == "https" else 80
    return parts.scheme, parts.hostname, parts.port or default_port
