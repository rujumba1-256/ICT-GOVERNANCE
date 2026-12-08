"""ICT Change Records + Risk Register.  Flask + SQLite, single file."""
import os, re, csv, io, sqlite3, secrets
from datetime import date, datetime, timedelta, timezone
from functools import wraps
from flask import (Flask, g, request, redirect, url_for, session,
                   render_template, flash, abort, Response)
from jinja2 import DictLoader
from werkzeug.security import generate_password_hash, check_password_hash

DATA = os.environ.get("DATA_DIR", "/data")
os.makedirs(DATA, exist_ok=True)
DB = os.path.join(DATA, "app.db")

def secret(name):
    """Read a secret from the file named in NAME_FILE (Docker secret) first, else from the environment."""
    p = os.environ.get(name + "_FILE")
    if p and os.path.exists(p): return open(p).read().strip()
    return os.environ.get(name, "")

app = Flask(__name__)
_sk = secret("SECRET_KEY")                            # preferred: Docker secret, kept out of the data volume
if not _sk:
    keyfile = os.path.join(DATA, "secret.key")        # fallback for local testing only
    if not os.path.exists(keyfile):
        open(keyfile, "w").write(secrets.token_hex(32))
    _sk = open(keyfile).read()
app.secret_key = _sk
app.config.update(
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",       # 1 when served over HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=int(os.environ.get("SESSION_MINUTES", "30"))))
if os.environ.get("BEHIND_PROXY") == "1":                                      # running behind Caddy
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

# ---------- DATABASE ----------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
  full_name TEXT, role TEXT NOT NULL DEFAULT 'viewer', active INTEGER DEFAULT 1,
  must_change INTEGER DEFAULT 0, failed INTEGER DEFAULT 0, locked_until TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS changes(
  id INTEGER PRIMARY KEY, change_date TEXT, title TEXT, system TEXT, change_type TEXT,
  description TEXT, reason TEXT, risk_level TEXT, approved_by TEXT, rollback_plan TEXT,
  status TEXT, created_by TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT);
CREATE TABLE IF NOT EXISTS risks(
  id INTEGER PRIMARY KEY, title TEXT, category TEXT, description TEXT,
  likelihood INTEGER, impact INTEGER, owner TEXT, mitigation TEXT, status TEXT,
  review_date TEXT, created_by TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT);
CREATE TABLE IF NOT EXISTS audit(
  id INTEGER PRIMARY KEY, ts TEXT, username TEXT, ip TEXT, action TEXT, entity TEXT,
  record_id INTEGER, summary TEXT, detail TEXT);
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d: d.close()

def init_db():
    c = sqlite3.connect(DB)
    c.executescript(SCHEMA)
    have = [r[1] for r in c.execute("PRAGMA table_info(users)")]      # upgrade older databases
    for n, d in (("must_change", "INTEGER DEFAULT 0"), ("failed", "INTEGER DEFAULT 0"), ("locked_until", "TEXT")):
        if n not in have: c.execute(f"ALTER TABLE users ADD COLUMN {n} {d}")
    for uid, h in c.execute("SELECT id,password_hash FROM users").fetchall():  # still on the published default?
        if check_password_hash(h, "ChangeMe123!"): c.execute("UPDATE users SET must_change=1 WHERE id=?", (uid,))
    if not c.execute("SELECT 1 FROM users").fetchone():   # first run: make the admin
        first_pw = secret("ADMIN_PASSWORD")
        if not first_pw: raise SystemExit("First run needs ADMIN_PASSWORD_FILE - run scripts/init-secrets.sh")
        c.execute("INSERT OR IGNORE INTO users(username,password_hash,full_name,role,must_change) VALUES(?,?,?,'admin',1)",
                  (os.environ.get("ADMIN_USER", "admin"),
                   generate_password_hash(first_pw),
                   "Administrator"))
    c.commit(); c.close()
init_db()

# ---------- WHAT EACH PAGE STORES ----------
# (column, label, input type, dropdown options)
OPT = lambda *a: list(a)
ENT = {
 "changes": {"title": "Change Records", "order": "change_date DESC, id DESC",
   "cols": ["change_date", "title", "system", "change_type", "status", "approved_by"],
   "fields": [
     ("change_date", "Date of change", "date", None),
     ("title", "Short title", "text", None),
     ("system", "System / component (e.g. Firewall)", "text", None),
     ("change_type", "Type", "select", OPT("Standard", "Normal", "Emergency")),
     ("description", "What was changed", "area", None),
     ("reason", "Why it was changed", "area", None),
     ("risk_level", "Risk of the change", "select", OPT("Low", "Medium", "High")),
     ("approved_by", "Approved by", "text", None),
     ("rollback_plan", "Rollback plan (how to undo it)", "area", None),
     ("status", "Status", "select", OPT("Planned", "Approved", "Implemented", "Rolled back", "Rejected"))]},
 "risks": {"title": "Risk Register", "order": "id DESC",
   "cols": ["title", "category", "likelihood", "impact", "score", "owner", "status", "review_date"],
   "fields": [
     ("title", "Risk title", "text", None),
     ("category", "Category", "select", OPT("Security", "Operational", "Compliance", "Vendor", "Financial", "Other")),
     ("description", "Description", "area", None),
     ("likelihood", "Likelihood (1 rare - 5 almost certain)", "int", OPT(1, 2, 3, 4, 5)),
     ("impact", "Impact (1 minor - 5 severe)", "int", OPT(1, 2, 3, 4, 5)),
     ("owner", "Risk owner", "text", None),
     ("mitigation", "Mitigation / controls", "area", None),
     ("status", "Status", "select", OPT("Open", "Mitigating", "Accepted", "Closed")),
     ("review_date", "Next review date", "date", None)]},
}
ROLES = {"viewer": 1, "editor": 2, "admin": 3}

def rating(score):
    return "High" if score >= 15 else "Medium" if score >= 8 else "Low"

# ---------- LOGIN / SECURITY ----------
def csrf():
    if "csrf" not in session: session["csrf"] = secrets.token_hex(16)
    return session["csrf"]
app.jinja_env.globals["csrf"] = csrf

MAX_TRIES, LOCK_MIN = 5, 15

def now(): return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

def audit(action, entity="", rid=None, summary="", detail="", user=None):
    """Append one line to the audit trail (there is no way to edit or delete these in the app)."""
    who = user or (g.user["username"] if g.get("user") else "-")
    db().execute("INSERT INTO audit(ts,username,ip,action,entity,record_id,summary,detail) VALUES(?,?,?,?,?,?,?,?)",
                 (now(), who, request.remote_addr, action, entity, rid, summary, detail))
    db().commit()

def pw_problem(pw):
    if len(pw) < 10: return "Password must be at least 10 characters."
    if not (re.search("[a-z]", pw) and re.search("[A-Z]", pw) and re.search("[0-9]", pw)):
        return "Password needs an uppercase letter, a lowercase letter and a number."
    if pw == "ChangeMe123!": return "Please choose a different password."

@app.before_request
def load_user():
    g.user = None
    if session.get("uid"):
        g.user = db().execute("SELECT * FROM users WHERE id=? AND active=1", (session["uid"],)).fetchone()
        if not g.user: session.clear()
    if request.method == "POST" and not secrets.compare_digest(
            request.form.get("_csrf", ""), session.get("csrf", "x")):
        abort(400)
    if g.user and g.user["must_change"] and request.endpoint not in ("account", "logout"):
        return redirect(url_for("account"))          # must pick a new password first

@app.after_request
def secure_headers(r):
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "same-origin"
    r.headers["Cache-Control"] = "no-store"
    r.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'unsafe-inline'; "
                                            "script-src 'none'; frame-ancestors 'none'; form-action 'self'")
    return r

def need(level):
    def deco(f):
        @wraps(f)
        def w(*a, **k):
            if not g.user: return redirect(url_for("login"))
            if ROLES[g.user["role"]] < level: abort(403)
            return f(*a, **k)
        return w
    return deco

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        un = request.form["username"].strip()
        u = db().execute("SELECT * FROM users WHERE username=?", (un,)).fetchone()
        if u and u["locked_until"] and u["locked_until"] > now():
            audit("login_blocked", summary="account temporarily locked", user=un)
            flash("Too many failed attempts. Please try again later.")
        elif u and u["active"] and check_password_hash(u["password_hash"], request.form["password"]):
            db().execute("UPDATE users SET failed=0, locked_until=NULL WHERE id=?", (u["id"],))
            session.clear(); session.permanent = True; session["uid"] = u["id"]
            audit("login", summary="signed in", user=un)
            return redirect(url_for("home"))
        else:
            if u:
                f = (u["failed"] or 0) + 1
                lock = (datetime.now(timezone.utc) + timedelta(minutes=LOCK_MIN)).strftime("%Y-%m-%d %H:%M:%S") if f >= MAX_TRIES else None
                db().execute("UPDATE users SET failed=?, locked_until=? WHERE id=?", (0 if lock else f, lock, u["id"]))
                db().commit()
            audit("login_failed", summary="wrong username or password", user=un)
            flash("Wrong username or password.")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    if g.user: audit("logout", summary="signed out")
    session.clear(); return redirect(url_for("login"))

@app.route("/account", methods=["GET", "POST"])
@need(1)
def account():
    if request.method == "POST":
        cur, new, conf = request.form["current"], request.form["new"], request.form["confirm"]
        if not check_password_hash(g.user["password_hash"], cur): flash("Your current password is wrong.")
        elif new != conf: flash("The new passwords do not match.")
        elif pw_problem(new): flash(pw_problem(new))
        else:
            db().execute("UPDATE users SET password_hash=?, must_change=0 WHERE id=?", (generate_password_hash(new), g.user["id"]))
            db().commit(); audit("password_change", "users", g.user["id"], "changed own password")
            flash("Password changed."); return redirect(url_for("home"))
    return render_template("account.html")

# ---------- PAGES ----------
@app.route("/")
@need(1)
def home():
    q = lambda s: db().execute(s).fetchone()[0]
    stats = {"Change records": q("SELECT COUNT(*) FROM changes"),
             "Changes in last 30 days": q("SELECT COUNT(*) FROM changes WHERE change_date >= date('now','-30 day')"),
             "Open risks": q("SELECT COUNT(*) FROM risks WHERE status IN ('Open','Mitigating')"),
             "High risks (score 15+)": q("SELECT COUNT(*) FROM risks WHERE likelihood*impact>=15 AND status!='Closed'")}
    return render_template("home.html", stats=stats)

def rows_for(ent):
    out = []
    for r in db().execute(f"SELECT * FROM {ent} ORDER BY {ENT[ent]['order']}"):
        r = dict(r)
        if ent == "risks":
            r["score"] = (r["likelihood"] or 0) * (r["impact"] or 0)
            r["rating"] = rating(r["score"])
        out.append(r)
    return out

@app.route("/<any(changes,risks):ent>/")
@need(1)
def listing(ent):
    return render_template("list.html", ent=ent, E=ENT[ent], rows=rows_for(ent))

@app.route("/<any(changes,risks):ent>.csv")
@need(1)
def export(ent):
    names = [f[0] for f in ENT[ent]["fields"]] + ["created_by", "created_at"]
    buf = io.StringIO(); w = csv.writer(buf); w.writerow(names)
    for r in db().execute(f"SELECT * FROM {ent} ORDER BY id"):
        w.writerow([r[n] for n in names])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={ent}.csv"})

def save(ent, rid=None):
    vals = {}
    for name, label, kind, opts in ENT[ent]["fields"]:
        v = request.form.get(name, "").strip()
        if not v and name in ("title", "change_date", "description", "reason"):
            flash(f"'{label}' is required."); return None
        vals[name] = int(v) if kind == "int" and v else v
    d = db()
    if rid:
        old = d.execute(f"SELECT * FROM {ent} WHERE id=?", (rid,)).fetchone()
        diff = "; ".join(f"{k}: '{old[k] or ''}' -> '{v}'" for k, v in vals.items() if str(old[k] or "") != str(v))
        sets = ",".join(f"{k}=?" for k in vals)
        d.execute(f"UPDATE {ent} SET {sets}, updated_at=CURRENT_TIMESTAMP WHERE id=?", [*vals.values(), rid])
        d.commit(); audit("edit", ent, rid, vals["title"], diff or "no field changed")
    else:
        vals["created_by"] = g.user["username"]
        cur = d.execute(f"INSERT INTO {ent}({','.join(vals)}) VALUES({','.join('?'*len(vals))})", list(vals.values()))
        d.commit(); audit("create", ent, cur.lastrowid, vals["title"],
                          "; ".join(f"{k}: {v}" for k, v in vals.items() if k != "created_by"))
    return True

@app.route("/<any(changes,risks):ent>/new", methods=["GET", "POST"])
@need(2)
def new(ent):
    if request.method == "POST" and save(ent): return redirect(url_for("listing", ent=ent))
    return render_template("form.html", ent=ent, E=ENT[ent], r=request.form or {"change_date": date.today().isoformat()})

@app.route("/<any(changes,risks):ent>/<int:rid>/edit", methods=["GET", "POST"])
@need(2)
def edit(ent, rid):
    row = db().execute(f"SELECT * FROM {ent} WHERE id=?", (rid,)).fetchone() or abort(404)
    if request.method == "POST" and save(ent, rid): return redirect(url_for("listing", ent=ent))
    return render_template("form.html", ent=ent, E=ENT[ent], r=request.form or dict(row), rid=rid)

@app.route("/<any(changes,risks):ent>/<int:rid>/delete", methods=["GET", "POST"])
@need(3)
def delete(ent, rid):
    row = db().execute(f"SELECT * FROM {ent} WHERE id=?", (rid,)).fetchone() or abort(404)
    if request.method == "POST":
        snapshot = "; ".join(f"{k}: {row[k]}" for k in row.keys())     # keep a copy in the audit log
        db().execute(f"DELETE FROM {ent} WHERE id=?", (rid,)); db().commit()
        audit("delete", ent, rid, row["title"], snapshot)
        return redirect(url_for("listing", ent=ent))
    return render_template("confirm.html", ent=ent, row=row, E=ENT[ent])

@app.route("/audit/")
@need(3)
def audit_log():
    return render_template("audit.html", rows=db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT 500").fetchall())

@app.route("/audit.csv")
@need(3)
def audit_csv():
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["time_utc", "user", "ip", "action", "entity", "record_id", "summary", "detail"])
    for r in db().execute("SELECT * FROM audit ORDER BY id"):
        w.writerow([r["ts"], r["username"], r["ip"], r["action"], r["entity"], r["record_id"], r["summary"], r["detail"]])
    return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=audit_log.csv"})

# ---------- USER ACCOUNTS (admin only) ----------
@app.route("/users/", methods=["GET", "POST"])
@need(3)
def users():
    if request.method == "POST":
        un, pw, role = request.form["username"].strip(), request.form["password"], request.form["role"]
        if not un or role not in ROLES: flash("Username and role are required.")
        elif pw_problem(pw): flash(pw_problem(pw))
        else:
            try:
                db().execute("INSERT INTO users(username,password_hash,full_name,role,must_change) VALUES(?,?,?,?,1)",
                             (un, generate_password_hash(pw), request.form["full_name"].strip(), role))
                db().commit(); audit("user_create", "users", None, un, f"role: {role}"); flash(f"User '{un}' created.")
            except sqlite3.IntegrityError:
                flash("That username already exists.")
    return render_template("users.html", users=db().execute("SELECT * FROM users ORDER BY username").fetchall(), roles=list(ROLES))

@app.route("/users/<int:uid>/toggle", methods=["POST"])
@need(3)
def toggle(uid):
    if uid == g.user["id"]: flash("You cannot disable your own account.")
    else:
        db().execute("UPDATE users SET active = 1-active, failed=0, locked_until=NULL WHERE id=?", (uid,)); db().commit()
        audit("user_toggle", "users", uid, "enabled/disabled account")
    return redirect(url_for("users"))

@app.route("/users/<int:uid>/reset", methods=["POST"])
@need(3)
def reset(uid):
    pw = request.form["password"]
    if pw_problem(pw): flash(pw_problem(pw))
    else:
        db().execute("UPDATE users SET password_hash=?, must_change=1, failed=0, locked_until=NULL WHERE id=?",
                     (generate_password_hash(pw), uid)); db().commit()
        audit("password_reset", "users", uid, "admin reset a password"); flash("Password reset. The user must change it at next login.")
    return redirect(url_for("users"))

# ---------- HTML TEMPLATES (kept inline so the app is one file) ----------
# Colour palette (NFSU brand): navy #102D55, gold #D4A62A, red #B8202E, white, charcoal #252525
BASE = """<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>ICT Governance</title><style>
:root{--navy:#102D55;--navy2:#1a3f73;--gold:#D4A62A;--red:#B8202E;--ink:#252525;--bg:#f2f4f8;--line:#e4e8ef;--mute:#6a7587}
*{box-sizing:border-box}
body{font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;background:var(--bg);color:var(--ink);font-size:15px}
.app{display:flex;min-height:100vh}
aside{width:228px;background:var(--navy);color:#fff;padding:24px 16px;display:flex;flex-direction:column;position:sticky;top:0;height:100vh;flex-shrink:0}
.brand{display:flex;align-items:center;gap:12px;padding:0 8px 24px;border-bottom:1px solid #ffffff22;margin-bottom:18px}
.logo{width:38px;height:38px;border-radius:10px;background:var(--gold);color:var(--navy);display:grid;place-items:center;font-weight:800}
.brand b{display:block;font-size:15px}.brand small{color:#9fb0cc;font-size:12px}
aside a.nav{display:block;color:#c9d3e3;padding:11px 14px;border-radius:10px;margin:3px 0;text-decoration:none;border-left:3px solid transparent;font-weight:500}
aside a.nav:hover{background:var(--navy2);color:#fff}
aside a.nav.on{background:var(--navy2);color:#fff;border-left-color:var(--gold)}
.me{margin-top:auto;border-top:1px solid #ffffff22;padding:16px 8px 0}
.me small{color:#9fb0cc;display:block;margin-bottom:10px}
.me button{width:100%;background:transparent;border:1px solid #ffffff44;color:#fff;border-radius:8px;padding:8px;cursor:pointer;font:inherit}
.me button:hover{border-color:var(--gold);color:var(--gold)}
main{flex:1;padding:34px 28px;min-width:0;max-width:1240px}
h1,h2{margin:0;color:var(--navy);letter-spacing:-.02em}h2{font-size:26px}h3{color:var(--navy);margin-top:0}
.head{display:flex;justify-content:space-between;align-items:center;margin-bottom:22px;gap:12px;flex-wrap:wrap}
.sub{color:var(--mute);margin:4px 0 0}
.card{background:#fff;border-radius:14px;padding:22px;box-shadow:0 1px 2px #10264a14,0 6px 20px #10264a0d;margin-bottom:18px;overflow-x:auto}
table{border-collapse:collapse;width:100%}
th{font-size:11.5px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute);text-align:left;padding:10px 9px;border-bottom:2px solid var(--line)}
td{padding:14px 9px;border-bottom:1px solid var(--line);vertical-align:top}
tr:hover td{background:#fafbfd}
td.t{font-weight:600;color:var(--navy)}
label{display:block;margin:16px 0 6px;font-weight:600;font-size:13.5px;color:var(--navy)}
input,select,textarea{width:100%;padding:10px 12px;border:1px solid #cfd6e2;border-radius:10px;font:inherit;background:#fff;color:var(--ink)}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--navy);box-shadow:0 0 0 3px #d4a62a55}
.btn{background:var(--navy);color:#fff;border:0;padding:10px 18px;border-radius:10px;cursor:pointer;text-decoration:none;display:inline-block;font:inherit;font-weight:600}
.btn:hover{background:var(--navy2)}
.btn.gold{background:var(--gold);color:var(--navy)}.btn.gold:hover{filter:brightness(1.07)}
.btn.ghost{background:#fff;color:var(--navy);border:1px solid #cfd6e2}.btn.ghost:hover{border-color:var(--navy)}
.btn.sm{padding:6px 12px;font-size:13px}
.msg{background:#fdf6e0;border-left:4px solid var(--gold);padding:12px 16px;border-radius:10px;margin-bottom:16px}
.pill,.badge{display:inline-block;padding:3px 11px;border-radius:99px;font-size:12.5px;font-weight:600;white-space:nowrap;background:#e8ecf3;color:var(--navy)}
.pill.High{background:#f9dde0;color:var(--red)}.pill.Medium{background:#faefc9;color:#8a6a07}.pill.Low{background:#dfe7f3;color:var(--navy)}
.b-Implemented,.b-Closed,.b-Approved{background:#dfe7f3;color:var(--navy)}
.b-Rejected,.b-Rolledback,.b-Emergency{background:#f9dde0;color:var(--red)}
.b-Planned,.b-Open,.b-Mitigating{background:#faefc9;color:#8a6a07}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:18px;margin-bottom:18px}
.stat{background:#fff;border-radius:14px;padding:20px 22px;box-shadow:0 1px 2px #10264a14,0 6px 20px #10264a0d;border-top:4px solid var(--navy)}
.stat:nth-child(2){border-top-color:var(--gold)}.stat:nth-child(4){border-top-color:var(--red)}
.stat span{color:var(--mute);font-size:13.5px}.stat b{display:block;font-size:38px;color:var(--navy);margin-top:6px;line-height:1}
form.inline{display:inline}details summary{cursor:pointer;color:var(--navy);font-weight:600}
.det{background:#f7f8fb;border-radius:10px;padding:12px 16px;margin:8px 0;max-width:460px}.det p{margin:6px 0}
.link{color:var(--navy);font-weight:600;text-decoration:none}.link:hover{color:var(--gold)}.link.del{color:var(--red);background:none;border:0;cursor:pointer;font:inherit;font-weight:600}
.login{display:grid;grid-template-columns:1.1fr 1fr;min-height:100vh}
.login .art{background:linear-gradient(160deg,var(--navy),#0a1f3d);color:#fff;padding:60px;display:flex;flex-direction:column;justify-content:center;border-right:6px solid var(--gold)}
.login .art h1{color:#fff;font-size:38px;line-height:1.15}.login .art p{color:#b9c6dc;max-width:420px;font-size:17px}
.login .art .logo{width:54px;height:54px;font-size:20px;margin-bottom:26px}
.login .box{display:flex;align-items:center;justify-content:center;background:#fff;padding:30px}.login form{width:100%;max-width:340px}
@media(max-width:860px){.app{flex-direction:column}aside{width:100%;height:auto;position:static;flex-direction:row;flex-wrap:wrap;align-items:center;padding:12px}
.brand{border:0;padding:0;margin:0 12px 0 0}.me{margin:0 0 0 auto;border:0;padding:0}main{padding:20px 16px}.login{grid-template-columns:1fr}.login .art{padding:30px;border:0;border-bottom:6px solid var(--gold)}}
</style></head><body>
{% block shell %}<div class=app><aside>
<div class=brand><div class=logo>ICT</div><div><b>ICT Governance</b><small>Change &amp; Risk</small></div></div>
<a class="nav {{ 'on' if request.path=='/' }}" href="{{ url_for('home') }}">Dashboard</a>
<a class="nav {{ 'on' if request.path.startswith('/changes') }}" href="{{ url_for('listing',ent='changes') }}">Change Records</a>
<a class="nav {{ 'on' if request.path.startswith('/risks') }}" href="{{ url_for('listing',ent='risks') }}">Risk Register</a>
{% if g.user.role=='admin' %}<a class="nav {{ 'on' if request.path.startswith('/users') }}" href="{{ url_for('users') }}">User Accounts</a>{% endif %}
{% if g.user.role=='admin' %}<a class="nav {{ 'on' if request.path.startswith('/audit') }}" href="{{ url_for('audit_log') }}">Audit Log</a>{% endif %}
<div class=me><small>Signed in as <b style="color:#fff">{{ g.user.username }}</b> · {{ g.user.role }}</small>
<a href="{{ url_for('account') }}" style="color:#c9d3e3;display:block;margin-bottom:10px;font-size:13px">Change my password</a>
<form method=post action="{{ url_for('logout') }}"><input type=hidden name=_csrf value="{{ csrf() }}"><button>Log out</button></form></div></aside>
<main>{% for m in get_flashed_messages() %}<div class=msg>{{ m }}</div>{% endfor %}{% block body %}{% endblock %}</main></div>{% endblock %}
</body></html>"""

T = {"base.html": BASE,
"login.html": """{% extends 'base.html' %}{% block shell %}<div class=login><div class=art><div class="logo brand-logo">ICT</div>
<h1>Every change recorded.<br>Every risk owned.</h1><p>A single place to log system changes, track risks, and show who approved what and why.</p></div>
<div class=box><form method=post><h2>Sign in</h2><p class=sub>Use your ICT governance account.</p>
{% for m in get_flashed_messages() %}<div class=msg>{{ m }}</div>{% endfor %}
<input type=hidden name=_csrf value="{{ csrf() }}"><label>Username</label><input name=username autofocus required>
<label>Password</label><input type=password name=password required><p><button class="btn gold" style="width:100%;margin-top:10px">Log in</button></p></form></div></div>{% endblock %}""",
"home.html": """{% extends 'base.html' %}{% block body %}<div class=head><div><h2>Dashboard</h2><p class=sub>Where things stand right now.</p></div>
<span>{% if g.user.role!='viewer' %}<a class="btn gold" href="{{ url_for('new',ent='changes') }}">+ Log a change</a> <a class="btn ghost" href="{{ url_for('new',ent='risks') }}">+ Add a risk</a>{% endif %}</span></div>
<div class=stats>{% for k,v in stats.items() %}<div class=stat><span>{{ k }}</span><b>{{ v }}</b></div>{% endfor %}</div>{% endblock %}""",
"list.html": """{% extends 'base.html' %}{% block body %}<div class=head><div><h2>{{ E.title }}</h2><p class=sub>{{ rows|length }} record{{ '' if rows|length==1 else 's' }}</p></div>
<span><a class="btn ghost" href="{{ url_for('export',ent=ent) }}">Export CSV</a>
{% if g.user.role!='viewer' %} <a class="btn gold" href="{{ url_for('new',ent=ent) }}">+ Add</a>{% endif %}</span></div>
<div class=card><table><tr>{% for c in E.cols %}<th>{{ c.replace('_',' ') }}</th>{% endfor %}<th></th></tr>
{% for r in rows %}<tr>{% for c in E.cols %}<td class="{{ 't' if c=='title' }}">{% if c=='score' %}<span class="pill {{ r.rating }}">{{ r.score }} · {{ r.rating }}</span>
{% elif c in ('status','change_type') %}<span class="badge b-{{ (r[c] or '')|replace(' ','') }}">{{ r[c] }}</span>{% else %}{{ r[c] or '' }}{% endif %}</td>{% endfor %}
<td style="white-space:nowrap"><details><summary>Details</summary><div class=det>
{% for f in E.fields if f[0] not in E.cols %}<p><b>{{ f[1] }}</b><br>{{ r[f[0]] or '-' }}</p>{% endfor %}
<small style="color:var(--mute)">Logged by {{ r.created_by }} on {{ r.created_at }}{% if r.updated_at %} · edited {{ r.updated_at }}{% endif %}</small></div></details>
{% if g.user.role!='viewer' %}<a class=link href="{{ url_for('edit',ent=ent,rid=r.id) }}">Edit</a>{% endif %}
{% if g.user.role=='admin' %} <a class="link del" href="{{ url_for('delete',ent=ent,rid=r.id) }}">Delete</a>{% endif %}</td></tr>
{% else %}<tr><td colspan=9 style="color:var(--mute)">Nothing recorded yet.</td></tr>{% endfor %}</table></div>{% endblock %}""",
"form.html": """{% extends 'base.html' %}{% block body %}<div class=head><div><h2>{{ 'Edit' if rid else 'New' }} · {{ E.title }}</h2></div></div><div class=card style="max-width:760px">
<form method=post><input type=hidden name=_csrf value="{{ csrf() }}">
{% for name,label,kind,opts in E.fields %}<label>{{ label }}</label>
{% if kind=='select' or kind=='int' %}<select name={{ name }}>{% for o in opts %}<option {{ 'selected' if r.get(name)|string==o|string }}>{{ o }}</option>{% endfor %}</select>
{% elif kind=='area' %}<textarea name={{ name }} rows=3>{{ r.get(name) or '' }}</textarea>
{% else %}<input type={{ kind }} name={{ name }} value="{{ r.get(name) or '' }}">{% endif %}{% endfor %}
<p style="margin-top:24px"><button class="btn gold">Save</button> <a class="btn ghost" href="{{ url_for('listing',ent=ent) }}">Cancel</a></p></form></div>{% endblock %}""",
"users.html": """{% extends 'base.html' %}{% block body %}<div class=head><div><h2>User Accounts</h2><p class=sub>Create accounts and control who can do what.</p></div></div>
<div class=card style="max-width:760px"><h3>Create a user</h3>
<form method=post><input type=hidden name=_csrf value="{{ csrf() }}"><label>Username</label><input name=username required>
<label>Full name</label><input name=full_name><label>Temporary password (10+ characters with upper, lower and a number; the user must change it at first login)</label><input type=password name=password required>
<label>Role</label><select name=role>{% for r in roles %}<option>{{ r }}</option>{% endfor %}</select>
<p style="margin-top:22px"><button class="btn gold">Create user</button></p></form></div>
<div class=card><table><tr><th>Username</th><th>Name</th><th>Role</th><th>Status</th><th>Actions</th></tr>
{% for u in users %}<tr><td class=t>{{ u.username }}</td><td>{{ u.full_name }}</td><td><span class=badge>{{ u.role }}</span></td>
<td><span class="badge {{ 'b-Implemented' if u.active else 'b-Rejected' }}">{{ 'Active' if u.active else 'Disabled' }}</span></td><td style="white-space:nowrap">
<form method=post class=inline action="{{ url_for('toggle',uid=u.id) }}"><input type=hidden name=_csrf value="{{ csrf() }}"><button class="btn ghost sm">{{ 'Disable' if u.active else 'Enable' }}</button></form>
<form method=post class=inline action="{{ url_for('reset',uid=u.id) }}"><input type=hidden name=_csrf value="{{ csrf() }}">
<input type=password name=password placeholder="new password" style="width:150px;padding:6px 10px" required> <button class="btn sm">Reset</button></form></td></tr>{% endfor %}</table></div>{% endblock %}"""}
T.update({
"account.html": """{% extends 'base.html' %}{% block body %}<div class=head><div><h2>Change my password</h2>
<p class=sub>{% if g.user.must_change %}You must choose a new password before continuing.{% else %}10+ characters with an uppercase letter, a lowercase letter and a number.{% endif %}</p></div></div>
<div class=card style="max-width:520px"><form method=post><input type=hidden name=_csrf value="{{ csrf() }}">
<label>Current password</label><input type=password name=current required><label>New password</label><input type=password name=new required>
<label>Repeat new password</label><input type=password name=confirm required><p style="margin-top:22px"><button class="btn gold">Save password</button></p></form></div>{% endblock %}""",
"confirm.html": """{% extends 'base.html' %}{% block body %}<div class=head><div><h2>Delete this record?</h2></div></div><div class=card style="max-width:560px">
<p><b>{{ row.title }}</b></p><p class=sub>This removes it from {{ E.title }}. A copy of its contents is kept in the Audit Log.</p>
<form method=post><input type=hidden name=_csrf value="{{ csrf() }}"><p style="margin-top:22px"><button class="btn" style="background:var(--red)">Yes, delete</button>
<a class="btn ghost" href="{{ url_for('listing',ent=ent) }}">Cancel</a></p></form></div>{% endblock %}""",
"audit.html": """{% extends 'base.html' %}{% block body %}<div class=head><div><h2>Audit Log</h2><p class=sub>Who did what, and when (UTC). Latest 500 shown; this log cannot be edited in the app.</p></div>
<a class="btn ghost" href="{{ url_for('audit_csv') }}">Export all as CSV</a></div><div class=card><table><tr><th>Time</th><th>User</th><th>IP</th><th>Action</th><th>Item</th><th>Details</th></tr>
{% for r in rows %}<tr><td style="white-space:nowrap">{{ r.ts }}</td><td class=t>{{ r.username }}</td><td>{{ r.ip }}</td><td><span class="badge {{ 'b-Rejected' if r.action in ('delete','login_failed','login_blocked') else '' }}">{{ r.action }}</span></td>
<td>{{ r.summary }}</td><td>{% if r.detail %}<details><summary>View</summary><div class=det style="word-break:break-word">{{ r.detail }}</div></details>{% endif %}</td></tr>{% endfor %}</table></div>{% endblock %}"""})
app.jinja_loader = DictLoader(T)
