"""Run from project root: python -m unittest discover -s tests -v"""
import csv
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.request import Request, build_opener, HTTPCookieProcessor
from urllib.error import HTTPError
from http.server import ThreadingHTTPServer

from app import make_handler
from ml import ThreatModel, validate_features, FEATURES
from storage import Store

ROOT = Path(__file__).resolve().parents[1]

def samples():
    with (ROOT/"data"/"sample_events.csv").open() as f:
        return list(csv.DictReader(f))

class SystemTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = ThreatModel()

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.store = Store(Path(self.tmp.name)/"test.db")
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.store, self.model))
        self.thread = Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.opener=build_opener(HTTPCookieProcessor())
        self.url = f"http://127.0.0.1:{self.server.server_port}"

        self.assertEqual(self.call("/api/stats")[0],401)
        self.assertEqual(self.call("/api/register",{"name":"owner","password":"local-test-only-123"})[0],200)

    def test_roles(self):
        self.assertEqual(self.call("/api/resources")[0],200)
        account={"name":"analyst","password":"analyst-test-only"}
        self.assertEqual(self.call("/api/register", account)[0],201)
        self.call("/api/logout",{})
        self.assertEqual(self.call("/api/events")[0],401)
        self.assertEqual(self.call("/api/login",account)[0],200)
        self.assertEqual(self.call("/api/admin")[0],403)
        self.assertEqual(self.call("/api/resources")[0],403)
        self.assertEqual(self.call("/api/register",account)[0],403)
        self.assertEqual(self.call("/api/url",{"flags":[1]*6})[0],200)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def call(self, path, data=None):
        request = Request(self.url+path)
        if data is not None:
            request = Request(self.url+path, json.dumps(data).encode(), {"Content-Type":"application/json"})
        try:
            with self.opener.open(request, timeout=15) as response:
                content = response.read()
                if "application/json" in response.headers["Content-Type"]:
                    content = json.loads(content)
                return response.status, content
        except HTTPError as exc:
            return exc.code, json.loads(exc.read())

    def test_samples(self):
        a=self.call("/api/resources")[1]
        b=self.call("/api/resources")[1]
        for key in ("cpu","ram","disk"):self.assertTrue(0<=a[key]<=100)
        self.assertIsNone(a["down"])
        self.assertGreaterEqual(b["up"],0)
        self.call("/api/logout",{})
        self.assertEqual(self.call("/api/resources")[0],401)

    def test_known_simulated_cases(self):
        expected = ["Normal", "Credential abuse", "Traffic anomaly", "Data transfer anomaly"]
        for row, label in zip(samples(), expected):
            result = self.model.predict(row)
            self.assertEqual(result["label"], label)
            self.assertTrue(0 <= result["risk"] <= 100)
            self.assertAlmostEqual(sum(result["probabilities"].values()), 100, delta=.3)

    def test_non_finite_and_invalid_features(self):
        row = samples()[0]
        for bad in ("nan", "inf", -1, 101, 1.5):
            with self.assertRaises(ValueError):
                validate_features(row | {"failed_logins_5m":bad})
        with self.assertRaises(ValueError):
            validate_features({})

    def test_http_dashboard_and_model(self):
        for path, content in [("/", b"ThreatNova"),("/logo.png", b"\x89PNG"),("/style.css",b".kpis"),("/app.js",b"refresh")]:
            status, payload = self.call(path)
            self.assertEqual(status, 200)
            self.assertIn(content,payload)
        status, model = self.call("/api/model")
        self.assertEqual(status,200)
        self.assertEqual(model["test_samples"],600)
        self.assertEqual(len(model["confusion_matrix"]),4)

    def test_create_triage_filter_export(self):
        status, event = self.call("/api/events",samples()[1])
        self.assertEqual(status,201)
        self.assertEqual(event["status"],"Open")
        self.assertGreater(event["risk"],40)
        event_id = event["id"]
        status, updated = self.call(f"/api/events/{event_id}/status",{"status":"Investigating","note":"Test note"})
        self.assertEqual(status,200)
        self.assertEqual(updated["note"],"Test note")
        self.assertEqual(len(self.call("/api/events?status=Investigating")[1]),1)
        self.assertEqual(self.call("/api/stats")[1]["active"],1)
        self.assertIn(b"Test note",self.call("/api/export")[1])
        self.assertEqual(self.call(f"/api/events/{event_id}/status",{"status":"Resolved"})[0],200)
        self.assertEqual(self.call("/api/stats")[1]["active"],0)
        self.assertEqual(self.call("/api/events/999/status",{"status":"Resolved"})[0],404)

    def test_atomic_batch_and_validation(self):
        valid = samples()[0]
        invalid = valid | {"requests_1m":"oops"}
        self.assertEqual(self.call("/api/import",{"events":[valid,invalid]})[0],400)
        self.assertEqual(self.call("/api/stats")[1]["total"],0)
        self.assertEqual(self.call("/api/import",{"events":samples()})[1]["created"],4)
        self.assertEqual(self.call("/api/stats")[1]["total"],4)
        self.assertEqual(self.call("/api/events",invalid)[0],400)
        self.assertEqual(self.call("/api/events?severity=Unknown")[0],400)

    def test_demo_and_csv_formula_escape(self):
        self.assertEqual(self.call("/api/demo",{"count":8})[1]["created"],8)
        self.assertEqual(self.call("/api/demo",{"count":101})[0],400)
        self.assertEqual(self.call("/api/events",samples()[0] | {"source":"=1+1"})[0],201)
        self.assertIn(b"'=1+1",self.call("/api/export")[1])

if __name__ == "__main__":
    unittest.main()
