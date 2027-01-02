"""Local accounts and expiring sessions for the shared training workspace."""
import hashlib, hmac, secrets, time, re, os, smtplib, ssl
from email.message import EmailMessage
from http.cookies import SimpleCookie

def setup(store):
    with store.connection() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt BLOB, digest BLOB, role TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, name TEXT, expires REAL);
        CREATE TABLE IF NOT EXISTS recovery(name TEXT PRIMARY KEY, code_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS logins(name TEXT, logged TEXT DEFAULT CURRENT_TIMESTAMP);
        """)

def digest(password,salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)

def session(store,cookie):
    token=SimpleCookie(cookie).get("tnsession")
    if not token: return None
    with store.connection() as db:
        row=db.execute("SELECT name,role FROM users JOIN sessions USING(name) WHERE token=? AND expires>?",(token.value,time.time())).fetchone()
        return dict(row) if row else None

def configured():
    return all(os.getenv("TN_"+key) for key in ("SMTP_HOST","SMTP_USER","SMTP_PASSWORD","RECIPIENT"))

def send_summary(stats):
    if not configured(): raise ValueError("Email is not configured. See README.")
    msg=EmailMessage()
    msg["From"]=os.environ["TN_SMTP_USER"]
    msg["To"]=os.environ["TN_RECIPIENT"]
    msg["Subject"]="ThreatNova | Local incident summary"
    msg.set_content(f"Training workspace. Active incidents: {stats['active']}. High or critical events (all statuses): {stats['high']}.")
    with smtplib.SMTP_SSL(os.environ["TN_SMTP_HOST"],465,timeout=10,context=ssl.create_default_context()) as server:
        server.login(os.environ["TN_SMTP_USER"],os.environ["TN_SMTP_PASSWORD"])
        server.send_message(msg)

def auth_request(handler,store,path,body):
    actor=handler.user()
    send=handler.respond
    if path=="/api/logout":
        token=SimpleCookie(handler.headers.get("Cookie","")).get("tnsession")
        if token:
            with store.connection() as db:
                db.execute("DELETE FROM sessions WHERE token=?",(token.value,))
                if actor and actor["role"]=="guest":
                    db.execute("DELETE FROM users WHERE name=? AND role='guest'",(actor["name"],))
                    db.execute("DELETE FROM events WHERE owner=?",("private:"+actor["name"],))
        return send(200,{},headers={"Set-Cookie":"tnsession=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/"})
    if path=="/api/email":
        if not actor or actor["role"]!="admin":return send(403,{"error":"Admin only"})
        try:send_summary(store.stats())
        except OSError:return send(502,{"error":"SMTP delivery failed. Check configuration."})
        return send(200,{"sent":True})
    name=body.get("name","")
    pw=body.get("password","")
    if not isinstance(name,str) or not re.fullmatch("[A-Za-z0-9_.-]{3,32}",name) or not isinstance(pw,str) or not 12<=len(pw)<=128:
        raise ValueError("Use 3–32 letters, digits, dots, dashes or underscores for the username and 12–128 characters for the password.")
    name=name.lower()
    with store.connection() as db:
        db.execute("BEGIN IMMEDIATE")
        if path=="/api/register":
            first=not db.execute("SELECT 1 FROM users LIMIT 1").fetchone()
            if not first and (not actor or actor["role"]!="admin"):return send(403,{"error":"Only an admin can add analysts."})
            if db.execute("SELECT 1 FROM users WHERE name=?",(name,)).fetchone():raise ValueError("Username already exists.")
            salt=secrets.token_bytes(16)
            db.execute("INSERT INTO users VALUES(?,?,?,?)",(name,salt,digest(pw,salt),"admin" if first else "analyst"))
            if not first:
                db.commit()
                return send(201,{"created":name})
        else:
            row=db.execute("SELECT * FROM users WHERE name=?",(name,)).fetchone()
            if not row or not hmac.compare_digest(digest(pw,row["salt"]),row["digest"]):return send(401,{"error":"Invalid username or password."})
        headers = issue(db,name)
    send(200,{"name":name},headers=headers)


def issue(db, name, guest=False):
    now = time.time()
    token = secrets.token_urlsafe(32)
    db.execute("DELETE FROM sessions WHERE expires<=?", (now,))
    expired = "SELECT name FROM users WHERE role='guest' AND NOT EXISTS (SELECT 1 FROM sessions WHERE sessions.name=users.name)"
    db.execute("INSERT INTO sessions VALUES(?,?,?)", (token, name, now+28800))
    db.execute("DELETE FROM events WHERE owner IN (SELECT 'private:' || name FROM (" + expired + ") AS stale)")
    db.execute("DELETE FROM users WHERE name IN (" + expired + ")")
    if not guest:
        db.execute("INSERT INTO logins(name) VALUES(?)", (name,))
    return {"Set-Cookie": f"tnsession={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800"}


def new_key(db, name):
    key = secrets.token_urlsafe(24)
    db.execute("INSERT INTO recovery VALUES(?,?) ON CONFLICT(name) DO UPDATE SET code_hash=excluded.code_hash",
               (name, hashlib.sha256(key.encode()).hexdigest()))
    return key


def public_access(handler, store, path, body):
    send = handler.respond
    with store.connection() as db:
        db.execute("BEGIN IMMEDIATE")
        if not db.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            return send(403, {"error":"Set up the administrator first."})
        if path == "/api/guest":
            name = "guest:" + secrets.token_hex(10)
            db.execute("INSERT INTO users(name,role) VALUES(?,'guest')", (name,))
            result = {}
        else:
            name = body.get("name")
            pw = body.get("password")
            if not isinstance(name,str) or not re.fullmatch("[A-Za-z0-9_.-]{3,32}", name):
                raise ValueError("Use 3–32 letters, digits, dots, dashes or underscores.")
            if not isinstance(pw,str) or not 12 <= len(pw) <= 128 or not pw.strip():
                raise ValueError("Choose a password of 12–128 characters.")
            name = name.lower()
            salt = secrets.token_bytes(16)
            if path == "/api/signup":
                if name in ("admin", "guest") or db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone():
                    raise ValueError("Choose a different username.")
                db.execute("INSERT INTO users VALUES(?,?,?,'member')", (name,salt,digest(pw,salt)))
            else:
                code = body.get("code")
                if not isinstance(code,str) or len(code)>100:
                    raise ValueError("Invalid recovery code.")
                hashed = hashlib.sha256(code.strip().encode()).hexdigest()
                row = db.execute("SELECT code_hash FROM recovery JOIN users USING(name) WHERE name=? AND role='member'",(name,)).fetchone()
                if not row or not hmac.compare_digest(row["code_hash"],hashed):
                    raise ValueError("Invalid username or recovery code.")
                db.execute("UPDATE users SET salt=?,digest=? WHERE name=?", (salt,digest(pw,salt),name))
                db.execute("DELETE FROM sessions WHERE name=?", (name,))
            result = {"recovery":new_key(db,name)}
        headers = issue(db, name, path == "/api/guest")
    send(201, result, headers=headers)


def google_enabled():
    return bool(os.getenv("TN_GOOGLE_CLIENT_ID") and os.getenv("TN_GOOGLE_CLIENT_SECRET"))


def google_login(handler, store, url):
    from urllib.parse import urlencode, parse_qs
    if not google_enabled():
        return handler.respond(404, {"error":"Google sign-in is not configured."})
    with store.connection() as db:
        if not db.execute("SELECT 1 FROM users WHERE role='admin'").fetchone():
            return handler.respond(403, {"error":"Set up the administrator first."})
    host = handler.headers["Host"]
    redirect = ("http://" if host.startswith(("localhost:", "127.0.0.1:")) else "https://") + host + "/auth/google/callback"
    client = os.environ["TN_GOOGLE_CLIENT_ID"]
    if url.path == "/auth/google":
        state = secrets.token_urlsafe(32)
        params = urlencode(dict(client_id=client, redirect_uri=redirect, response_type="code",
                                scope="openid", state=state, nonce=hashlib.sha256(state.encode()).hexdigest()))
        return handler.respond(302, {}, headers={
            "Location":"https://accounts.google.com/o/oauth2/v2/auth?"+params,
            "Set-Cookie":f"tnstate={state}; Max-Age=300; SameSite=Lax; HttpOnly; Path=/auth/google/callback"})
    query = parse_qs(url.query)
    cookie = SimpleCookie(handler.headers.get("Cookie","")).get("tnstate")
    state = query.get("state",[""])[0]
    fail = {"Location":"/?google=failed", "Set-Cookie":"tnstate=; Max-Age=0; HttpOnly; SameSite=Lax; Path=/auth/google/callback"}
    if not cookie or not state or not state.isascii() or not hmac.compare_digest(cookie.value,state) or not query.get("code"):
        return handler.respond(303, {}, headers=fail)
    try:
        import requests
        from google.oauth2 import id_token
        from google.auth.transport.requests import Request
        token = requests.post("https://oauth2.googleapis.com/token", timeout=10, data={
            "code":query["code"][0], "client_id":client, "client_secret":os.environ["TN_GOOGLE_CLIENT_SECRET"],
            "redirect_uri":redirect,"grant_type":"authorization_code"})
        token.raise_for_status()
        claims = id_token.verify_oauth2_token(token.json()["id_token"],Request(),client)
        if claims["nonce"] != hashlib.sha256(state.encode()).hexdigest() or not claims["sub"]:
            raise ValueError()
        name = "google:" + hashlib.sha256(claims["sub"].encode()).hexdigest()
    except Exception:
        return handler.respond(303, {}, headers=fail)
    with store.connection() as db:
        db.execute("INSERT INTO users(name,role) VALUES(?,'google') ON CONFLICT(name) DO NOTHING",(name,))
        headers = issue(db, name)
    handler.respond(303, {}, headers={**headers,"Location":"/"})
