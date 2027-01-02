"""WSGI bridge to the same dashboard and API used by Start.bat."""
import json
import logging
import os
import secrets
import time
from collections import deque
from threading import Lock

from werkzeug.wrappers import Request, Response

import accounts
from app import MAX_BODY, make_handler
from ml import ThreatModel
from storage import Store


def create_app():
    host = os.environ["RENDER_EXTERNAL_HOSTNAME"].lower()
    password = os.environ["TN_ADMIN_PASSWORD"]
    if not host or not 16 <= len(password) <= 128 or not password.strip():
        raise RuntimeError("Set a private TN_ADMIN_PASSWORD (16 to 128 characters).")
    store = Store(os.getenv("TN_DATABASE_URL") or os.getenv("TN_DB_PATH", "/tmp/threatnova.db"))
    accounts.setup(store)
    with store.connection() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT * FROM users WHERE name='admin'").fetchone()
        if row is None or not secrets.compare_digest(row["digest"], accounts.digest(password, row["salt"])):
            salt = secrets.token_bytes(16)
            db.execute("DELETE FROM sessions WHERE name='admin'")
            db.execute("INSERT INTO users VALUES(?,?,?,?) ON CONFLICT(name) DO UPDATE SET digest=excluded.digest,salt=excluded.salt,role=excluded.role",
                       ("admin", salt, accounts.digest(password, salt), "admin"))
    attempts = deque()
    lock = Lock()

    class CloudHandler(make_handler(store, ThreatModel())):
        def __init__(self, req):
            self.path = req.full_path
            self.headers = req.headers
            self.req = req
            self.response = None

        def allowed(self):
            return self.req.host.lower() == host and (
                self.req.method != "POST" or self.headers.get("Origin") == "https://" + host)

        def body(self):
            if self.req.mimetype != "application/json":
                raise ValueError("Send application/json.")
            data = json.loads(self.req.get_data())
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object.")
            return data

        def log_error(self, fmt, *args):
            logging.error(fmt, *args)

        def respond(self, status, body, content_type="application/json; charset=utf-8", headers=None):
            if not isinstance(body, bytes):
                body = json.dumps(body, allow_nan=False).encode()
            out = Response(body, status=status, content_type=content_type, headers=headers)
            if "Set-Cookie" in out.headers:
                out.headers["Set-Cookie"] += "; Secure"
            out.headers["Cache-Control"] = "no-store"
            out.headers["X-Content-Type-Options"] = "nosniff"
            out.headers["Content-Security-Policy"] = (
                "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            self.response = out

    @Request.application
    def application(req):
        req.max_content_length = MAX_BODY
        if req.path == "/healthz" and req.method in ("GET", "HEAD"):
            return Response("ok")
        handler = CloudHandler(req)
        if not handler.allowed():
            return Response("Invalid host or origin", 403)
        if req.method in ("GET", "HEAD"):
            handler.do_GET()
        elif req.method == "POST":
            if not req.content_length or req.content_length > MAX_BODY:
                return Response("Invalid body size", 413)
            if req.path in ("/api/login","/api/signup","/api/reset","/api/guest"):
                # Single-worker training deployment. Bound total password verification work.
                with lock:
                    now = time.monotonic()
                    while attempts and attempts[0] <= now - 60:
                        attempts.popleft()
                    if len(attempts) >= 20:
                        return Response('{"error":"Try again in one minute."}', 429, mimetype="application/json")
                    attempts.append(now)
            handler.do_POST()
        else:
            return Response("Method not allowed", 405)
        return handler.response
    return application
