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
            "TN_DATABASE_URL":os.getenv("TN_TEST_DATABASE_URL",""),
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

    def test_private_workspaces(self):
        url = "https://demo.example.org"
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "RENDER_EXTERNAL_HOSTNAME":"demo.example.org", "TN_ADMIN_PASSWORD":secrets.token_urlsafe(24),
            "TN_DATABASE_URL":os.getenv("TN_TEST_DATABASE_URL",""), "TN_DB_PATH":tmp+"/private.db",
            "TN_GOOGLE_CLIENT_ID":"test", "TN_GOOGLE_CLIENT_SECRET":"mock"
        }):
            app = create_app()
            alice, bob, guest = Client(app), Client(app), Client(app)
            def get(client, path):
                return client.get(path,base_url=url)
            def post(client,path,**data):
                return client.post("/api/"+path,json=data,headers={"Origin":url},base_url=url)
            creds = dict(name="member01",password=secrets.token_urlsafe(20))
            key = post(alice,"signup",**creds,role="admin").json["recovery"]
            self.assertEqual(get(alice,"/api/admin").status_code,403)
            self.assertEqual(post(alice,"register",**creds).status_code,403)
            self.assertEqual(post(bob,"signup",**creds).status_code,400)
            self.assertEqual(post(bob,"signup",name="member02",password=creds["password"]).status_code,201)
            self.assertEqual(post(guest,"guest").status_code,201)
            self.assertEqual(get(guest,"/api/resources").status_code,403)
            event = post(alice,"demo",count=1)
            self.assertEqual(event.status_code,201)
            item = get(alice,"/api/events").json[0]
            for other in (guest,bob):
                self.assertEqual(get(other,"/api/stats").json["total"],0)
                self.assertEqual(get(other,"/api/events").json,[])
                self.assertNotIn(item["source"].encode(), get(other,"/api/export").data)
                self.assertEqual(post(other,f"events/{item['id']}/status",status="Resolved").status_code,404)
            self.assertEqual(post(guest,"demo",count=2).status_code,201)
            self.assertEqual(post(guest,"logout").status_code,200)
            self.assertEqual(post(guest,"guest").status_code,201)
            self.assertEqual(get(guest,"/api/stats").json["total"],0)
            new = dict(name=creds["name"],password=secrets.token_urlsafe(20))
            reset = Client(app)
            self.assertEqual(post(reset,"reset",code="wrong",**new).status_code,400)
            self.assertNotEqual(post(reset,"reset",code=key,**new).json["recovery"],key)
            self.assertEqual(get(alice,"/api/events").status_code,401)
            self.assertEqual(post(reset,"reset",code=key,**new).status_code,400)
            self.assertEqual(post(alice,"login",**creds).status_code,401)
            fresh = Client(create_app())
            self.assertEqual(post(fresh,"login",**new).status_code,200)
            self.assertEqual(get(fresh,"/api/stats").json["total"],1)
            from urllib.parse import urlsplit,parse_qs
            google = Client(app)
            self.assertEqual(get(google,"/auth/google/callback?state=x&code=bad").location,"/?google=failed")
            params = parse_qs(urlsplit(get(google,"/auth/google").location).query)
            with patch("requests.post") as exchange, patch("google.oauth2.id_token.verify_oauth2_token") as verify:
                exchange.return_value.json.return_value = {"id_token":"testtoken"}
                verify.return_value = {"sub":"test-subject","nonce":params["nonce"][0]}
                self.assertEqual(get(google,"/auth/google/callback?code=test&state="+params["state"][0]).location,"/")
                self.assertEqual(get(google,"/api/session").json["user"]["role"],"google")
                self.assertEqual(get(google,"/api/stats").json["total"],0)
