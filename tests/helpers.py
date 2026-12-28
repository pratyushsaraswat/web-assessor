"""Starts the supplied lab, or a tiny fake site with custom responses."""
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from scanner.config import Config
from scanner.engine import run_scan

LAB = Path(__file__).parent.parent / "lab" / "lab.py"
HTML = ("Content-Type", "text/html")


def scan(origin, **settings):
    """Run a scan and return (status, {check_id: result})."""
    settings = {"analyst_password": "analyst-lab", "admin_password": "admin-lab", **settings}
    results = []
    status = run_scan(Config(origin=origin, **settings), results)
    return status, {r["check_id"]: r for r in results}


def start_lab(test_class, variant):
    """Run the real lab on a free port until the test class ends."""
    with ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as server:
        port = server.server_port
    process = subprocess.Popen([sys.executable, str(LAB), "--variant", variant, "--port", str(port)],
                               stdout=subprocess.PIPE, text=True)

    def stop():
        process.terminate()
        process.wait()
        process.stdout.close()

    test_class.addClassCleanup(stop)
    if not re.search("listening", process.stdout.readline()):
        raise RuntimeError("The lab did not start")
    return f"http://127.0.0.1:{port}"


def start_fake_site(test, routes):
    """Serve {path: (status, headers, body)}. Returns (origin, requests seen).

    A route can also be a function that receives the request and returns those three values.
    """
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.form = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            seen.append(self.path)
            route = routes.get(self.path, (404, [], "{}"))
            status, headers, body = route(self) if callable(route) else route
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body.encode())
            except OSError:
                pass  # the scanner already gave up (timeout tests)

        do_POST = do_GET

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return f"http://127.0.0.1:{server.server_port}", seen
