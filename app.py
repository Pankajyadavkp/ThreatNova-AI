"""Local HTTP server. Run: python app.py. No API key or cloud service required."""
from __future__ import annotations
import argparse, accounts, url_model
import monitor
import csv
import io
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
import re
from ml import FEATURES, ThreatModel, validate_features, generate_rows
from storage import Store, STATUSES

ROOT = Path(__file__).resolve().parent
MAX_BODY = 256 * 1024
SEVERITIES = {"Normal", "Low", "Medium", "High", "Critical"}


def event_record(body, model):
    if not isinstance(body, dict):
        raise ValueError("Expected an event object.")
    source = str(body.get("source", "manual")).strip()
    if not source or len(source) > 80 or any(ord(c) < 32 for c in source):
        raise ValueError("Source must be 1–80 printable characters.")
    raw = body.get("features", body)
    features = dict(zip(FEATURES, validate_features(raw)))
    return source, features, model.predict(features)


def csv_safe(value):
    # Prevent spreadsheet formula injection from user-provided source/note fields.
    text = str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) else text


def make_handler(store, model):
    accounts.setup(store)
    resources=monitor.Monitor()
    url_classifier=url_model.fit()
    class Handler(BaseHTTPRequestHandler):
        def user(self):
            if not hasattr(self,"_actor"):
                self._actor = accounts.session(store,self.headers.get("Cookie",""))
            return self._actor

        def workspace(self):
            return store.scoped(self.user())

        def log_request(self, code="-", size="-"):
            self.log_message("%s %s %s", self.command, self.path.split("?")[0], code)

        def allowed(self):
            hosts=[f"{name}:{self.server.server_port}" for name in ("localhost","127.0.0.1")]
            host=self.headers.get("Host")
            return host in hosts and self.headers.get("Origin","http://"+host)=="http://"+host

        server_version = "CyberSentinel/1.0"
        def respond(self, status, body, content_type="application/json; charset=utf-8", headers=None):
            if not isinstance(body, bytes):
                body = json.dumps(body, allow_nan=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'")
            for k,v in (headers or {}).items():
                self.send_header(k,v)
            self.end_headers()
            self.wfile.write(body)

        def body(self):
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                raise ValueError("Invalid Content-Length.") from None
            if n <= 0 or n > MAX_BODY:
                raise ValueError("Request body must be between 1 byte and 256 KB.")
            if self.headers.get_content_type() != "application/json":
                raise ValueError("Send application/json.")
            try:
                payload = json.loads(self.rfile.read(n))
            except (ValueError, UnicodeDecodeError):
                raise ValueError("Invalid JSON.") from None
            if not isinstance(payload, dict):
                raise ValueError("Expected a JSON object.")
            return payload

        def do_GET(self):
            try:
                if not self.allowed(): return self.respond(403,{"error":"Local requests only"})
                url = urlsplit(self.path)
                paths = {"/logo.png": ("logo.png", "image/png"), "/": ("index.html", "text/html"), "/style.css": ("style.css", "text/css"),
                         "/app.js": ("app.js", "text/javascript")}
                if url.path in ("/auth/google","/auth/google/callback"):
                    return accounts.google_login(self,store,url)
                if url.path in paths:
                    f, mime = paths[url.path]
                    self.respond(200, (ROOT / "web" / f).read_bytes(), mime if mime == "image/png" else mime+"; charset=utf-8")
                elif url.path=="/api/session":
                    with store.connection() as db:
                        first=not db.execute("SELECT 1 FROM users LIMIT 1").fetchone()
                    self.respond(200,{"user":self.user(),"first":first,"email":accounts.configured(),"google":accounts.google_enabled(),"postgres":bool(store.dsn)})
                elif not self.user():self.respond(401,{"error":"Sign in first."})
                elif url.path=="/api/resources":
                    if self.user()["role"]!="admin":return self.respond(403,{"error":"Admin only"})
                    self.respond(200,resources.read())
                elif url.path=="/api/admin":
                    if self.user()["role"]!="admin":return self.respond(403,{"error":"Admin only"})
                    with store.connection() as db:
                        rows=db.execute("SELECT name,logged FROM logins ORDER BY logged DESC LIMIT 12").fetchall()
                    self.respond(200,[{"name":r["name"],"logged":str(r["logged"])} for r in rows])
                elif url.path == "/api/stats":
                    self.respond(200, self.workspace().stats())
                elif url.path == "/api/model":
                    self.respond(200, model.metrics)
                elif url.path == "/api/events":
                    q = parse_qs(url.query)
                    status, severity = q.get("status", [""])[0], q.get("severity", [""])[0]
                    if (status and status not in STATUSES) or (severity and severity not in SEVERITIES):
                        raise ValueError("Unknown filter.")
                    self.respond(200, self.workspace().list(status, severity))
                elif url.path == "/api/export":
                    out = io.StringIO()
                    fields = ["id","timestamp","source","label","severity","risk","status","note",*FEATURES]
                    writer = csv.DictWriter(out, fieldnames=fields)
                    writer.writeheader()
                    for e in self.workspace().list(limit=10000):
                        writer.writerow({k: csv_safe((e | e["features"]).get(k,"")) for k in fields})
                    self.respond(200, out.getvalue().encode("utf-8"), "text/csv; charset=utf-8",
                                 {"Content-Disposition": 'attachment; filename="incidents.csv"'})
                else:
                    self.respond(404, {"error": "Not found."})
            except ValueError as exc:
                self.respond(400, {"error": str(exc)})
            except Exception as exc:
                self.log_error("GET failed: %s", exc)
                self.respond(500, {"error": "Internal server error."})

        def do_POST(self):
            try:
                path = urlsplit(self.path).path
                if not self.allowed(): return self.respond(403,{"error":"Local requests only"})
                body = self.body()
                if path in ("/api/signup","/api/reset","/api/guest"):
                    return accounts.public_access(self,store,path,body)
                if path in ("/api/login","/api/logout","/api/register","/api/email"):
                    return accounts.auth_request(self,store,path,body)
                if not self.user():return self.respond(401,{"error":"Sign in first."})
                if path=="/api/url":return self.respond(200,url_model.assess(url_classifier,body.get("flags")))
                if path == "/api/events":
                    self.respond(201, self.workspace().add_many([event_record(body, model)])[0])
                elif path == "/api/import":
                    events = body.get("events")
                    if not isinstance(events, list) or not 1 <= len(events) <= 250:
                        raise ValueError("Import 1–250 events at a time.")
                    records = [event_record(row, model) for row in events]
                    self.respond(201, {"created": len(self.workspace().add_many(records))})
                elif path == "/api/demo":
                    count = body.get("count", 30)
                    if type(count) is not int or not 1 <= count <= 100:
                        raise ValueError("Count must be a whole number from 1 to 100.")
                    import secrets
                    rows = generate_rows(count, secrets.randbits(32))
                    records = [event_record({"source": f"demo-host-{i % 8 + 1:02}", "features": r}, model)
                               for i, r in enumerate(rows)]
                    self.respond(201, {"created": len(self.workspace().add_many(records))})
                else:
                    match = re.fullmatch(r"/api/events/(\d+)/status", path)
                    if not match:
                        self.respond(404, {"error": "Not found."})
                        return
                    result = self.workspace().update(int(match[1]), body.get("status"), body.get("note",""))
                    self.respond(200, result) if result else self.respond(404, {"error": "Event not found."})
            except (ValueError, TypeError) as exc:
                self.respond(400, {"error": str(exc)})
            except Exception as exc:
                self.log_error("POST failed: %s", exc)
                self.respond(500, {"error": "Internal server error."})
    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    model = ThreatModel()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(Store(), model))
    print(f"ThreatNova AI running at http://127.0.0.1:{args.port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        server.server_close()

if __name__ == "__main__":
    main()
