"""SQLite or PostgreSQL persistence with parameterized SQL and atomic incident updates."""
from __future__ import annotations
import json
from copy import copy
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATUSES = {"Open", "Investigating", "Resolved", "False positive"}


class Postgres:
    """Small DB-API adapter for the app's fixed, parameterized SQL statements."""
    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, args=()):
        if sql == "BEGIN IMMEDIATE":
            return self.conn.execute("LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE")
        return self.conn.execute(sql.replace("?", "%s"), args)

    def executescript(self, ddl):
        for statement in ddl.split(";"):
            if statement.strip():
                self.execute(statement.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "BIGSERIAL PRIMARY KEY")
                             .replace(" BLOB", " BYTEA").replace(" REAL", " DOUBLE PRECISION")
                             .replace("logged TEXT DEFAULT CURRENT_TIMESTAMP", "logged TIMESTAMP DEFAULT CURRENT_TIMESTAMP"))

    def commit(self):
        self.conn.commit()


class Store:
    owner = "team"
    limit = None

    def scoped(self, user):
        if not user:
            raise ValueError("Sign in first.")
        scoped = copy(self)
        if user["role"] not in ("admin", "analyst"):
            scoped.owner = "private:" + user["name"]
            scoped.limit = 100 if user["role"] == "guest" else 2000
        return scoped

    def __init__(self, path=None):
        self.dsn = path if str(path).startswith(("postgres://", "postgresql://")) else None
        if self.dsn:
            path = None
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

            if self.dsn:
                db.execute("ALTER TABLE events ADD COLUMN IF NOT EXISTS owner TEXT NOT NULL DEFAULT 'team'")
            elif not any(r["name"] == "owner" for r in db.execute("PRAGMA table_info(events)")):
                db.execute("ALTER TABLE events ADD COLUMN owner TEXT NOT NULL DEFAULT 'team'")
            db.execute("CREATE INDEX IF NOT EXISTS owner_events ON events(owner, id)")

    @contextmanager
    def connection(self):
        if self.dsn:
            import psycopg
            from psycopg.rows import dict_row
            with psycopg.connect(self.dsn, row_factory=dict_row, connect_timeout=8,
                                 prepare_threshold=None) as connection:
                yield Postgres(connection)
            return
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
        result.pop("owner", None)
        result["features"] = json.loads(result["features"])
        result["prediction"] = json.loads(result["prediction"])
        return result

    def add_many(self, records):
        with self.connection() as db:
            if self.limit:
                if self.dsn:
                    db.execute("SELECT name FROM users WHERE name=? FOR UPDATE", (self.owner[8:],))
                else:
                    db.execute("BEGIN IMMEDIATE")
                count = db.execute("SELECT COUNT(*) AS n FROM events WHERE owner=?", (self.owner,)).fetchone()["n"]
                if count + len(records) > self.limit:
                    raise ValueError(f"Workspace capacity is {self.limit} training events.")
            rows = []
            for source, features, prediction in records:
                status = "Resolved" if prediction["severity"] == "Normal" else "Open"
                cur = db.execute("""INSERT INTO events(owner,timestamp,source,features,prediction,label,severity,risk,status)
                    VALUES(?,?,?,?,?,?,?,?,?) RETURNING *""", (self.owner,
                    datetime.now(timezone.utc).isoformat(timespec="seconds"), source,
                    json.dumps(features), json.dumps(prediction), prediction["label"],
                    prediction["severity"], prediction["risk"], status))
                rows.append(self.decode(cur.fetchone()))
            return rows

    def list(self, status="", severity="", limit=250):
        terms, args = ["owner=?"], [self.owner]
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
                COUNT(CASE WHEN severity != 'Normal' THEN 1 END) AS flagged,
                COUNT(CASE WHEN status IN ('Open','Investigating') THEN 1 END) AS active,
                COUNT(CASE WHEN severity IN ('High','Critical') THEN 1 END) AS high
                FROM events WHERE owner=?""", (self.owner,)).fetchone()
            result = dict(row)
            for field in ("label", "severity"):
                query = f"SELECT {field},COUNT(*) AS n FROM events WHERE owner=? GROUP BY {field}"
                result["by_"+field] = {r[field]:r["n"] for r in db.execute(query, (self.owner,))}
            return result

    def update(self, event_id, status, note):
        if status not in STATUSES:
            raise ValueError("Unknown status.")
        if not isinstance(note, str) or len(note) > 500:
            raise ValueError("Note must be at most 500 characters.")
        with self.connection() as db:
            cur = db.execute("UPDATE events SET status=?, note=? WHERE id=? AND owner=?", (status, note, event_id, self.owner))
            if cur.rowcount == 0:
                return None
            return self.decode(db.execute("SELECT * FROM events WHERE id=? AND owner=?", (event_id,self.owner)).fetchone())
