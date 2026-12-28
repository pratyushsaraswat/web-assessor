"""HTTP client that never leaves the authorized origin."""
from dataclasses import dataclass, field
from http.cookiejar import DefaultCookiePolicy
from urllib.parse import urljoin, urlsplit

import requests

from .config import get_origin

MAX_REDIRECTS = 5
MAX_BODY_BYTES = 1_000_000


class RequestFailed(Exception):
    """Technical failure, such as a timeout or refused connection."""


class OutOfScope(Exception):
    """The next request would leave the authorized origin."""


@dataclass
class Reply:
    status: int
    headers: object  # case-insensitive; getlist() returns repeated headers
    body: str
    path: str
    redirects: list = field(default_factory=list)  # earlier replies, oldest first

    @property
    def hops(self):
        """Every reply received, including the redirects."""
        return self.redirects + [self]


class Client:
    """One client = one separate cookie session."""

    def __init__(self, origin, timeout):
        self.origin = origin
        self.timeout = timeout
        self.session = requests.Session()
        self.session.trust_env = False  # ignore system proxies and .netrc
        # Like browsers do on loopback, send Secure cookies over local HTTP.
        self.session.cookies.set_policy(
            DefaultCookiePolicy(secure_protocols=("http", "https"))
        )

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, form):
        return self.request("POST", path, form)

    def request(self, method, path, form=None):
        """Send a request and follow redirects one by one."""
        url = urljoin(self.origin, path)
        redirects = []
        try:
            while True:
                reply, location = self._send_once(method, url, form)
                reply.redirects = list(redirects)
                if not location:
                    return reply
                if len(redirects) == MAX_REDIRECTS:
                    raise RequestFailed(f"Too many redirects from {path}")
                redirects.append(reply)
                url = urljoin(url, location)
                if reply.status not in (307, 308):  # only these repeat a POST
                    method, form = "GET", None
        except requests.Timeout:
            raise RequestFailed(f"Request to {path} timed out") from None
        except (requests.RequestException, ValueError) as error:
            # The type name only: full messages may contain sensitive URLs.
            raise RequestFailed(
                f"Request to {path} failed ({type(error).__name__})"
            ) from None

    def _send_once(self, method, url, form):
        request = self.session.prepare_request(requests.Request(method, url, data=form))
        # Check the final prepared URL: it is exactly what will be contacted.
        if get_origin(request.url) != get_origin(self.origin):
            raise OutOfScope("A request outside the authorized origin was blocked")

        with self.session.send(
            request, timeout=self.timeout, allow_redirects=False, stream=True
        ) as response:
            body = b""
            for chunk in response.iter_content(8192):
                body += chunk
                if len(body) > MAX_BODY_BYTES:
                    raise RequestFailed("Response was too large to assess")
            reply = Reply(
                status=response.status_code,
                headers=response.raw.headers,
                body=body.decode("utf-8", errors="replace"),
                path=urlsplit(request.url).path,
            )
            return reply, self.session.get_redirect_target(response)
