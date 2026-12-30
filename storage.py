"""SQLite persistence with parameterized SQL and atomic incident updates."""
from __future__ import annotations
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATUSES = {"Open", "Investigating", "Resolved", "False positive"}


class Store:
    def __init__(self, path=None):
        self.path = Path(path) if path else ROOT / "data" / "incidents.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source TEXT NOT NULL,
                    features TEXT NOT NULL,
                    prediction TEXT NOT NULL,
                    label TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS events_status ON events(status);
                CREATE INDEX IF NOT EXISTS events_severity ON events(severity);
            """)

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def decode(row):
        result = dict(row)
        result["features"] = json.loads(result["features"])
        result["prediction"] = json.loads(result["prediction"])
        return result

    def add_many(self, records):
        ids = []
        with self.connection() as db:
            for source, features, prediction in records:
                status = "Resolved" if prediction["severity"] == "Normal" else "Open"
                cur = db.execute("""INSERT INTO events(timestamp,source,features,prediction,label,severity,risk,status)
                    VALUES(?,?,?,?,?,?,?,?)""", (
                    datetime.now(timezone.utc).isoformat(timespec="seconds"), source,
                    json.dumps(features), json.dumps(prediction), prediction["label"],
                    prediction["severity"], prediction["risk"], status))
                ids.append(cur.lastrowid)
            return [self.decode(db.execute("SELECT * FROM events WHERE id=?", (i,)).fetchone()) for i in ids]

    def list(self, status="", severity="", limit=250):
        terms, args = [], []
        for column, value in (("status", status), ("severity", severity)):
            if value:
                terms.append(column + " = ?")
                args.append(value)
        where = " WHERE " + " AND ".join(terms) if terms else ""
        with self.connection() as db:
            return [self.decode(row) for row in db.execute(
                "SELECT * FROM events" + where + " ORDER BY id DESC LIMIT ?", (*args, limit))]

    def stats(self):
        with self.connection() as db:
            row = db.execute("""SELECT COUNT(*) AS total,
                COALESCE(SUM(severity != 'Normal'),0) AS flagged,
                COALESCE(SUM(status IN ('Open','Investigating')),0) AS active,
                COALESCE(SUM(severity IN ('High','Critical')),0) AS high
                FROM events""").fetchone()
            result = dict(row)
            result["by_label"] = {r[0]: r[1] for r in db.execute("SELECT label,COUNT(*) FROM events GROUP BY label")}
            result["by_severity"] = {r[0]: r[1] for r in db.execute("SELECT severity,COUNT(*) FROM events GROUP BY severity")}
            return result

    def update(self, event_id, status, note):
        if status not in STATUSES:
            raise ValueError("Unknown status.")
        if not isinstance(note, str) or len(note) > 500:
            raise ValueError("Note must be at most 500 characters.")
        with self.connection() as db:
            cur = db.execute("UPDATE events SET status=?, note=? WHERE id=?", (status, note, event_id))
            if cur.rowcount == 0:
                return None
            return self.decode(db.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone())
