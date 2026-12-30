"""Local accounts and expiring sessions for the shared training workspace."""
import hashlib, hmac, secrets, time, re, os, smtplib, ssl
from email.message import EmailMessage
from http.cookies import SimpleCookie

def setup(store):
    with store.connection() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt BLOB, digest BLOB, role TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, name TEXT, expires REAL);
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
            with store.connection() as db: db.execute("DELETE FROM sessions WHERE token=?",(token.value,))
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
        token=secrets.token_urlsafe(32)
        db.execute("DELETE FROM sessions WHERE expires<=?",(time.time(),))
        db.execute("INSERT INTO sessions VALUES(?,?,?)",(token,name,time.time()+28800))
        db.execute("INSERT INTO logins(name) VALUES(?)",(name,))
    send(200,{"name":name},headers={"Set-Cookie":f"tnsession={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800"})
