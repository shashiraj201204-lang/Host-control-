"""
XIRUS CLOUD CONTROL
Minimal two-file Flask control plane. Provides:
- Master-password login (session based)
- MySQL project registry and heartbeat table
- Hostable connector enrollment via shared API key
- Project list, health, last-seen, URL, and runtime metadata
- Per-project maintenance flag
- Manual health check / ping
- Secure random route allocation
- JSON API for connector heartbeat and status

Provider deployment (Railway/Render) is deliberately exposed as an adapter boundary:
connect provider credentials and implement provider-specific API operations before
enabling deploy/start/stop/restart in production. This app does not pretend those
operations work without provider credentials and provider API implementation.
"""
import os, secrets, hashlib, hmac, time, json
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlparse

import requests
import mysql.connector
from flask import Flask, request, jsonify, session, redirect, url_for, render_template_string, flash

import config

app = Flask(__name__)
app.secret_key = config.SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=config.COOKIE_SECURE,
    PERMANENT_SESSION_LIFETIME=60 * 60 * config.SESSION_HOURS,
)

def db():
    return mysql.connector.connect(**config.DATABASE, connection_timeout=8)

def init_db():
    conn = db()
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS xirus_projects (
        id BIGINT AUTO_INCREMENT PRIMARY KEY,
        project_key VARCHAR(80) NOT NULL UNIQUE,
        name VARCHAR(160) NOT NULL,
        public_url TEXT,
        route_token VARCHAR(40) NOT NULL UNIQUE,
        runtime VARCHAR(80) DEFAULT 'unknown',
        status VARCHAR(32) DEFAULT 'unknown',
        maintenance TINYINT(1) DEFAULT 0,
        connector_id VARCHAR(100),
        last_seen DATETIME NULL,
        cpu_percent FLOAT NULL,
        ram_percent FLOAT NULL,
        network_in BIGINT NULL,
        network_out BIGINT NULL,
        request_count BIGINT DEFAULT 0,
        response_ms FLOAT NULL,
        error_count BIGINT DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4""")
    try:
        cur.execute("ALTER TABLE xirus_projects ADD COLUMN endpoints TEXT")
    except mysql.connector.Error as e:
        if e.errno != 1060: raise  # column pehle se hai
    conn.commit()
    cur.close()
    conn.close()

def authorized_page(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def valid_target(raw):
    try:
        p = urlparse(raw or "")
        return p.scheme == "https" and bool(p.netloc)
    except Exception:
        return False

def get_project(project_key):
    conn = db()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM xirus_projects WHERE project_key=%s", (project_key,))
    row = cur.fetchone()
    cur.close()
    conn.close()
    return row

LOGIN_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>XIRUS CLOUD</title><link href="https://fonts.googleapis.com/css2?family=Sora:wght@600;800&family=Nunito+Sans:wght@400;700&display=swap" rel="stylesheet"><style>
:root{color-scheme:dark;--bg:#0c090c;--cocoa:#241816;--line:#47302b;--pink:#f6b7cd;--text:#f8eef1;--muted:#bba6a8;--ok:#8fdcaa;--warn:#ffcb80}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 "Nunito Sans",system-ui,sans-serif}
h1,h2,.brand,.num{font-family:Sora,system-ui,sans-serif;margin:0;line-height:1.2}a{color:var(--pink);overflow-wrap:anywhere}
input,button{font:inherit;border-radius:10px;padding:11px 14px;border:1px solid var(--line)}input{background:#120d0f;color:var(--text);width:100%}
button{background:transparent;color:var(--pink);font-weight:700;cursor:pointer}button:hover{background:#3a2529}.primary,.primary:hover{background:var(--pink);color:#2a111b;border-color:var(--pink)}
:focus-visible{outline:2px solid var(--pink);outline-offset:2px}.muted{color:var(--muted)}.msg{border-left:3px solid var(--pink);background:var(--cocoa);padding:10px 14px}
body{min-height:100vh;display:grid;place-items:center;padding:20px}form{width:min(100%,380px);background:var(--cocoa);border:1px solid var(--line);border-radius:28px 28px 8px 28px;padding:32px;display:grid;gap:14px}
.brand{color:var(--pink);font-size:32px}</style></head><body><form method="post"><h1 class="brand">Xirus Cloud</h1><div class="muted">Enter your master password to open the control centre.</div>
{% for m in get_flashed_messages() %}<div class="msg">{{m}}</div>{% endfor %}<input name="password" type="password" aria-label="Master password" placeholder="Master password" required autofocus><button class="primary">Open dashboard</button></form></body></html>"""

DASH_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>XIRUS CLOUD</title><link href="https://fonts.googleapis.com/css2?family=Sora:wght@600;800&family=Nunito+Sans:wght@400;700&display=swap" rel="stylesheet"><style>
:root{color-scheme:dark;--bg:#0c090c;--cocoa:#241816;--line:#47302b;--pink:#f6b7cd;--text:#f8eef1;--muted:#bba6a8;--ok:#8fdcaa;--warn:#ffcb80}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 "Nunito Sans",system-ui,sans-serif}
h1,h2,.brand,.num{font-family:Sora,system-ui,sans-serif;margin:0;line-height:1.2}a{color:var(--pink);overflow-wrap:anywhere}
input,button{font:inherit;border-radius:10px;padding:11px 14px;border:1px solid var(--line)}input{background:#120d0f;color:var(--text);width:100%}
button{background:transparent;color:var(--pink);font-weight:700;cursor:pointer}button:hover{background:#3a2529}.primary,.primary:hover{background:var(--pink);color:#2a111b;border-color:var(--pink)}
:focus-visible{outline:2px solid var(--pink);outline-offset:2px}.muted{color:var(--muted)}.msg{border-left:3px solid var(--pink);background:var(--cocoa);padding:10px 14px}
header{display:flex;justify-content:space-between;align-items:center;padding:16px max(18px,calc((100% - 1100px)/2));background:var(--cocoa);border-bottom:1px solid var(--line)}.brand{color:var(--pink);font-size:19px}
main{max-width:1136px;margin:auto;padding:26px 18px}.num{font-size:44px;color:var(--pink)}.pulse{display:flex;gap:5px;margin:14px 0 26px}.pulse i{flex:1;height:10px;border-radius:5px;background:var(--warn);opacity:.55}.pulse i.on{background:var(--ok);opacity:1}
.add{display:grid;grid-template-columns:1fr 2fr auto;gap:10px;margin-bottom:26px}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,320px),1fr));gap:14px}
article{background:var(--cocoa);border:1px solid var(--line);border-radius:22px 22px 6px 22px;padding:18px}h2{font-size:18px}.state{color:var(--warn);font-weight:700}.state.on{color:var(--ok)}
dl{display:grid;grid-template-columns:auto 1fr;gap:4px 14px;margin:14px 0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}.actions{display:flex;gap:8px;flex-wrap:wrap}
@media(max-width:650px){.add{grid-template-columns:1fr}}</style></head><body><header><div class="brand">Xirus Cloud</div><a href="/logout">Log out</a></header><main>
{% for m in get_flashed_messages() %}<p class="msg">{{m}}</p>{% endfor %}
<h1><span class="num">{{healthy}}</span> of {{projects|length}} websites online</h1>
<div class="pulse" aria-hidden="true">{% for p in projects %}<i class="{{'on' if p.online}}"></i>{% endfor %}</div>
<form class="add" method="post" action="/projects/add"><input name="name" aria-label="Project name" placeholder="Project name" required><input name="url" type="url" aria-label="Website URL" placeholder="https://your-site.example" required><button class="primary">Add website</button></form>
<div class="grid">{% for p in projects %}<article><h2>{{p.name}}</h2><div class="state {{'on' if p.online}}">{{'● Online' if p.online else '○ No recent heartbeat'}}{% if p.maintenance %}, maintenance on{% endif %}</div>
<a href="{{p.public_url}}" target="_blank" rel="noopener">{{p.public_url}}</a>
<dl><dt>Runtime</dt><dd>{{p.runtime}}</dd><dt>CPU</dt><dd>{{p.cpu_percent ~ '%' if p.cpu_percent is not none else 'Not measured'}}</dd><dt>RAM</dt><dd>{{p.ram_percent ~ '%' if p.ram_percent is not none else 'Not measured'}}</dd><dt>Last seen (UTC)</dt><dd>{{p.last_seen or 'Never'}}</dd><dt>Route</dt><dd>/{{p.route_token}}</dd></dl>
<details><summary>Screen preview</summary><iframe src="{{p.public_url}}" loading="lazy" title="Preview of {{p.name}}" sandbox="allow-scripts allow-forms allow-same-origin" style="width:100%;height:420px;border:0;background:#fff;border-radius:10px"></iframe></details>
<details><summary>Endpoints ({{p.endpoints|length}})</summary><ul>{% for e in p.endpoints %}<li>{% if '<' in e %}{{e}}{% else %}<a href="{{p.public_url.rstrip('/')}}{{e}}" target="_blank" rel="noopener">{{e}}</a>{% endif %}</li>{% endfor %}</ul></details>
<div class="actions"><form method="post" action="/projects/{{p.project_key}}/check"><button>Ping now</button></form><form method="post" action="/projects/{{p.project_key}}/maintenance"><button>{{'Turn maintenance off' if p.maintenance else 'Turn maintenance on'}}</button></form></div></article>
{% else %}<p class="muted">No websites yet. Add one above or connect a hostable.</p>{% endfor %}</div></main></body></html>"""

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        supplied = request.form.get("password", "")
        expected = config.MASTER_PASSWORD
        if supplied and hmac.compare_digest(supplied.encode(), expected.encode()):
            session.clear()
            session["logged_in"] = True
            session.permanent = True
            return redirect(url_for("dashboard"))
        flash("Invalid password.")
    return render_template_string(LOGIN_HTML)

@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.get("/")
@authorized_page
def dashboard():
    conn = db()
    cur = conn.cursor(dictionary=True)
    cur.execute("SELECT * FROM xirus_projects ORDER BY updated_at DESC")
    projects = cur.fetchall()
    cur.close(); conn.close()
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    for p in projects:
        p["online"] = bool(p["status"] == "healthy" and p["last_seen"] and (now-p["last_seen"]).total_seconds() < config.HEARTBEAT_STALE_SECONDS)
    healthy = sum(p["online"] for p in projects)
    for p in projects:
        p["endpoints"] = json.loads(p["endpoints"] or "[]")
    return render_template_string(DASH_HTML, projects=projects, healthy=healthy)

@app.post("/projects/add")
@authorized_page
def add_project():
    name = (request.form.get("name") or "").strip()[:160]
    public_url = (request.form.get("url") or "").strip()
    if not name or not valid_target(public_url):
        flash("Enter a project name and valid HTTPS URL.")
        return redirect(url_for("dashboard"))
    key = secrets.token_urlsafe(18)
    route = "xirus" + str(secrets.randbelow(900000) + 100000)
    conn = db(); cur = conn.cursor()
    try:
        cur.execute("INSERT INTO xirus_projects(project_key,name,public_url,route_token) VALUES(%s,%s,%s,%s)", (key,name,public_url,route))
        conn.commit()
    finally:
        cur.close(); conn.close()
    return redirect(url_for("dashboard"))

@app.post("/projects/<project_key>/maintenance")
@authorized_page
def toggle_maintenance(project_key):
    conn=db(); cur=conn.cursor()
    cur.execute("UPDATE xirus_projects SET maintenance=1-maintenance WHERE project_key=%s", (project_key,))
    conn.commit(); cur.close(); conn.close()
    return redirect(url_for("dashboard"))

@app.post("/projects/<project_key>/check")
@authorized_page
def check_project(project_key):
    p=get_project(project_key)
    if p and valid_target(p["public_url"]):
        try:
            r=requests.get(p["public_url"].rstrip("/")+"/health", timeout=8, allow_redirects=False)
            flash(f"{p['name']}: HTTP {r.status_code}")
        except requests.RequestException as e:
            flash(f"{p['name']}: not reachable ({type(e).__name__})")
    else:
        flash("Project not found or URL invalid.")
    return redirect(url_for("dashboard"))

@app.post("/api/v1/enroll")
def enroll():
    if not hmac.compare_digest(request.headers.get("X-Xirus-Key","").encode(), config.CONTROL_API_KEY.encode()):
        return jsonify(ok=False,error="unauthorized"),401
    data=request.get_json(silent=True) or {}
    name=(data.get("name") or "Hostable project")[:160]
    public_url=(data.get("public_url") or "").strip()
    connector_id=(data.get("connector_id") or "").strip()[:100]
    if not valid_target(public_url) or not connector_id:
        return jsonify(ok=False,error="public_url must be HTTPS and connector_id is required"),400
    conn=db(); cur=conn.cursor()
    try:
        cur.execute("SELECT id,project_key,route_token FROM xirus_projects WHERE connector_id=%s OR TRIM(TRAILING '/' FROM public_url)=%s ORDER BY id LIMIT 1",
            (connector_id,public_url.rstrip("/")))
        found=cur.fetchone()
        if found:
            cur.execute("UPDATE xirus_projects SET connector_id=%s,public_url=%s,status='healthy',last_seen=UTC_TIMESTAMP() WHERE id=%s",
                (connector_id,public_url,found[0]))
            row=found[1:]
        else:
            row=(secrets.token_urlsafe(18),"xirus"+str(secrets.randbelow(900000)+100000))
            cur.execute("INSERT INTO xirus_projects(project_key,name,public_url,route_token,connector_id,status,last_seen) VALUES(%s,%s,%s,%s,%s,'healthy',UTC_TIMESTAMP())",
                (row[0],name,public_url,row[1],connector_id))
        conn.commit()
    finally:
        cur.close();conn.close()
    return jsonify(ok=True,project_key=row[0],route_token=row[1]),200

@app.post("/api/v1/heartbeat")
def heartbeat():
    if not hmac.compare_digest(request.headers.get("X-Xirus-Key","").encode(), config.CONTROL_API_KEY.encode()):
        return jsonify(ok=False,error="unauthorized"),401
    data=request.get_json(silent=True) or {}
    connector_id=(data.get("connector_id") or "")[:100]
    if not connector_id:
        return jsonify(ok=False,error="connector_id required"),400
    conn=db();cur=conn.cursor()
    cur.execute("""UPDATE xirus_projects SET status=%s,last_seen=UTC_TIMESTAMP(),runtime=%s,
        cpu_percent=%s,ram_percent=%s,network_in=%s,network_out=%s,request_count=%s,
        response_ms=%s,error_count=%s,endpoints=%s WHERE connector_id=%s""",
        ("healthy",str(data.get("runtime","unknown"))[:80],data.get("cpu_percent"),data.get("ram_percent"),
         data.get("network_in"),data.get("network_out"),data.get("request_count",0),
         data.get("response_ms"),data.get("error_count",0),
         json.dumps([str(x)[:200] for x in (data.get("endpoints") or [])[:100] if str(x).startswith("/")]),connector_id))
    changed=cur.rowcount
    conn.commit();cur.close();conn.close()
    if not changed:
        return jsonify(ok=False,error="connector not enrolled"),404
    return jsonify(ok=True,received_at=datetime.now(timezone.utc).isoformat()),200

@app.get("/api/v1/maintenance/<connector_id>")
def maintenance_status(connector_id):
    conn=db();cur=conn.cursor(dictionary=True)
    cur.execute("SELECT maintenance FROM xirus_projects WHERE connector_id=%s",(connector_id,))
    row=cur.fetchone();cur.close();conn.close()
    if not row: return jsonify(ok=False,error="not found"),404
    return jsonify(ok=True,maintenance=bool(row["maintenance"]))

@app.get("/health")
def health():
    return jsonify(ok=True,service="xirus-control")

init_db()

if __name__ == "__main__":
    app.run(host=config.HOST,port=config.PORT,debug=False)
