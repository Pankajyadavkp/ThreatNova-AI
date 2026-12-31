import os
import secrets
import tempfile
import unittest
from unittest.mock import patch
from werkzeug.test import Client
from cloud import create_app


class HostedTest(unittest.TestCase):
    def test_dashboard(self):
        url = "https://demo.example.org"
        password = secrets.token_urlsafe(24)
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "RENDER_EXTERNAL_HOSTNAME": "demo.example.org",
            "TN_ADMIN_PASSWORD": password, "TN_DB_PATH": tmp + "/test.db"
        }):
            client = Client(create_app())
            def get(path):
                return client.get(path, base_url=url)
            def post(path, payload, origin=url):
                return client.post(path, json=payload, base_url=url, headers={"Origin": origin})
            creds = {"name": "admin", "password": password}
            for path in ("/", "/healthz", "/style.css", "/app.js", "/logo.png"):
                self.assertEqual(get(path).status_code, 200)
            self.assertFalse(get("/api/session").json["first"])
            self.assertEqual(get("/api/stats").status_code, 401)
            self.assertEqual(post("/api/register", creds).status_code, 403)
            self.assertEqual(post("/api/login", creds, "https://bad.example.org").status_code, 403)
            login = post("/api/login", creds)
            self.assertIn("Secure", login.headers["Set-Cookie"])
            self.assertEqual(post("/api/demo", {"count": 3}).status_code, 201)
            self.assertEqual(len(get("/api/events").json), 3)
            for path in ("/api/model", "/api/stats", "/api/admin", "/api/resources", "/api/export"):
                self.assertEqual(get(path).status_code, 200)
            self.assertEqual(post("/api/logout", {}).status_code, 200)
            self.assertEqual(get("/api/stats").status_code, 401)
