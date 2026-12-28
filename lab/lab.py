"""SecOps assessment lab. Local training use only."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlsplit, parse_qs
import secrets, argparse

parser = argparse.ArgumentParser()
parser.add_argument("--port", type=int, default=8081)
parser.add_argument("--variant", choices=["mixed", "secure"], default="mixed")
args = parser.parse_args()
sessions = {}
mixed = args.variant == "mixed"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, headers=(), kind="application/json"):
        import json
        data = (json.dumps(body) if kind == "application/json" else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind)
        for k,v in headers:
            self.send_header(k,v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def role(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie", ""))
            return sessions.get(c["lab_session"].value) if "lab_session" in c else None
        except Exception:
            return None

    def do_POST(self):
        if self.path != "/login":
            return self.reply(404, {"error":"not_found"})
        size = min(int(self.headers.get("Content-Length", "0")), 4096)
        form = parse_qs(self.rfile.read(size).decode(errors="replace"))
        user = form.get("username", [""])[0]
        password = form.get("password", [""])[0]
        if (user, password) not in [("analyst","analyst-lab"), ("admin","admin-lab")]:
            return self.reply(200, {"authenticated":False})
        token = secrets.token_urlsafe(24)
        sessions[token] = user
        flags = "; Path=/; SameSite=Lax" + ("" if mixed else "; HttpOnly")
        self.reply(200, {"authenticated":True}, [("Set-Cookie","lab_session="+token+flags)])

    def do_GET(self):
        path = urlsplit(self.path).path
        role = self.role()
        if path == "/":
            return self.reply(200, "<h1>Assessment Lab</h1><a href='/catalog'>Catalog</a>", kind="text/html")
        if path == "/login":
            return self.reply(200, "<form method='post'><input name='username'><input name='password' type='password'><button>Login</button></form>", kind="text/html")
        if path == "/whoami":
            return self.reply(200 if role else 401, {"role":role})
        if path == "/catalog":
            headers = [("Content-Security-Policy","frame-ancestors 'none'"),("X-Content-Type-Options","nosniff")]
            return self.reply(200, "<h1>Public catalog</h1>", headers, "text/html")
        if path == "/private/profile":
            if not role:
                return self.reply(401, {"error":"authentication_required"})
            headers = [("Cache-Control","public, max-age=60" if mixed else "no-store")]
            return self.reply(200, {"profile":"Synthetic profile"}, headers)
        if path == "/admin":
            if role != "admin" and not (mixed and role == "analyst"):
                return self.reply(403 if role else 401, {"error":"access_denied"})
            return self.reply(200, {"admin_record":"Synthetic restricted record"})
        if path == "/diagnostics":
            if mixed:
                return self.reply(500, {"debug_trace":"Synthetic diagnostic trace"})
            return self.reply(500, {"error":"internal_error"})
        return self.reply(404, {"error":"not_found"})

print(f"Assessment lab listening on http://127.0.0.1:{args.port}", flush=True)
ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
