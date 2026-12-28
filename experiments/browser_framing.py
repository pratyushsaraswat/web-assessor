"""Does a real browser frame a page that sends both framing headers?

Usage: python experiments/browser_framing.py "path/to/chrome"
Only loopback is used. The framed page loads /beacon-NAME if the browser shows it.
"""
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

XFO = ("X-Frame-Options", "DENY")
CASES = {
    "no-headers": [],
    "xfo-deny": [XFO],
    "csp-any-plus-xfo-deny": [("Content-Security-Policy", "frame-ancestors *"), XFO],
    "report-only-csp": [("Content-Security-Policy-Report-Only", "frame-ancestors 'none'")],
}
framed = set()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        name = self.path.strip("/")
        if name.startswith("beacon-"):
            framed.add(name.removeprefix("beacon-"))
        body = f"<img src='/beacon-{name}'>" if name in CASES else ""
        if not name:
            body = "".join(f"<iframe src='/{case}'></iframe>" for case in CASES)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        for header in CASES.get(name, []):
            self.send_header(*header)
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
    subprocess.run([sys.argv[1], "--headless", "--disable-gpu", "--no-first-run",
                    f"--user-data-dir={profile}", "--virtual-time-budget=3000", "--dump-dom",
                    f"http://127.0.0.1:{server.server_port}/"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=45)
for case in CASES:
    print(f"{case:25} {'framed' if case in framed else 'blocked'}")
