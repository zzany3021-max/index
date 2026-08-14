import os
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, send_from_directory, abort
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
DB_PATH = os.path.join(BASE_DIR, "database.db")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("FILESHARE_SECRET", "change-this-local-secret")
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 500 * 1024 * 1024

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        is_admin INTEGER DEFAULT 0,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        owner_id INTEGER NOT NULL,
        original_name TEXT NOT NULL,
        stored_name TEXT UNIQUE NOT NULL,
        token TEXT UNIQUE NOT NULL,
        size INTEGER DEFAULT 0,
        password_hash TEXT,
        expires_at TEXT,
        downloads INTEGER DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY(owner_id) REFERENCES users(id)
    );
    """)
    if con.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        con.execute(
            "INSERT INTO users(username,password_hash,is_admin,created_at) VALUES(?,?,1,?)",
            ("admin", generate_password_hash("admin123"), datetime.now().isoformat(timespec="seconds"))
        )
    con.commit()
    con.close()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        con = db()
        user = con.execute("SELECT is_admin FROM users WHERE id=?", (session["user_id"],)).fetchone()
        con.close()
        if not user or not user["is_admin"]:
            abort(403)
        return fn(*args, **kwargs)
    return wrapper

def current_user():
    if "user_id" not in session:
        return None
    con = db()
    u = con.execute("SELECT * FROM users WHERE id=?", (session["user_id"],)).fetchone()
    con.close()
    return u

@app.context_processor
def inject_user():
    return {"current_user": current_user()}

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        if len(username) < 3 or len(password) < 4:
            flash("Username 3+ characters aur password 4+ characters hona chahiye.", "error")
            return redirect(url_for("register"))
        con = db()
        try:
            con.execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                        (username, generate_password_hash(password), datetime.now().isoformat(timespec="seconds")))
            con.commit()
            flash("Registration successful. Login karein.", "success")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Username already exists.", "error")
        finally:
            con.close()
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username","").strip()
        password = request.form.get("password","")
        con = db()
        u = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        con.close()
        if u and check_password_hash(u["password_hash"], password):
            session["user_id"] = u["id"]
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "error")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    con = db()
    stats = {
        "files": con.execute("SELECT COUNT(*) FROM files WHERE owner_id=?", (session["user_id"],)).fetchone()[0],
        "downloads": con.execute("SELECT COALESCE(SUM(downloads),0) FROM files WHERE owner_id=?", (session["user_id"],)).fetchone()[0],
        "size": con.execute("SELECT COALESCE(SUM(size),0) FROM files WHERE owner_id=?", (session["user_id"],)).fetchone()[0]
    }
    files = con.execute("SELECT * FROM files WHERE owner_id=? ORDER BY id DESC", (session["user_id"],)).fetchall()
    con.close()
    return render_template("dashboard.html", stats=stats, files=files)

@app.route("/upload", methods=["POST"])
@login_required
def upload():
    f = request.files.get("file")
    if not f or not f.filename:
        flash("File select karein.", "error")
        return redirect(url_for("dashboard"))
    original = secure_filename(f.filename)
    if not original:
        flash("Invalid filename.", "error")
        return redirect(url_for("dashboard"))
    stored = secrets.token_hex(16) + "_" + original
    path = os.path.join(UPLOAD_FOLDER, stored)
    f.save(path)
    size = os.path.getsize(path)
    token = secrets.token_urlsafe(18)

    password = request.form.get("file_password","").strip()
    expiry = request.form.get("expiry","0")
    expires_at = None
    try:
        hours = int(expiry)
        if hours > 0:
            expires_at = (datetime.now() + timedelta(hours=hours)).isoformat(timespec="seconds")
    except ValueError:
        pass

    con = db()
    con.execute("""INSERT INTO files(owner_id,original_name,stored_name,token,size,password_hash,expires_at,created_at)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (session["user_id"], original, stored, token, size,
                 generate_password_hash(password) if password else None,
                 expires_at, datetime.now().isoformat(timespec="seconds")))
    con.commit()
    con.close()
    flash("File uploaded successfully.", "success")
    return redirect(url_for("dashboard"))

@app.route("/delete/<int:file_id>", methods=["POST"])
@login_required
def delete_file(file_id):
    con = db()
    row = con.execute("SELECT * FROM files WHERE id=? AND owner_id=?", (file_id, session["user_id"])).fetchone()
    if not row:
        con.close()
        abort(404)
    try:
        os.remove(os.path.join(UPLOAD_FOLDER, row["stored_name"]))
    except FileNotFoundError:
        pass
    con.execute("DELETE FROM files WHERE id=?", (file_id,))
    con.commit()
    con.close()
    flash("File deleted.", "success")
    return redirect(url_for("dashboard"))

@app.route("/share/<token>", methods=["GET","POST"])
def share(token):
    con = db()
    row = con.execute("""SELECT files.*, users.username AS owner
                         FROM files JOIN users ON users.id=files.owner_id
                         WHERE files.token=?""", (token,)).fetchone()
    if not row:
        con.close()
        abort(404)
    if row["expires_at"] and datetime.fromisoformat(row["expires_at"]) < datetime.now():
        con.close()
        return render_template("expired.html", file=row), 410

    if row["password_hash"]:
        if request.method == "POST":
            pwd = request.form.get("password","")
            if not check_password_hash(row["password_hash"], pwd):
                con.close()
                flash("Wrong file password.", "error")
                return render_template("unlock.html", file=row)
        else:
            con.close()
            return render_template("unlock.html", file=row)

    con.execute("UPDATE files SET downloads=downloads+1 WHERE id=?", (row["id"],))
    con.commit()
    con.close()
    return redirect(url_for("download_token", token=token))

@app.route("/download/token/<token>")
def download_token(token):
    con = db()
    row = con.execute("SELECT * FROM files WHERE token=?", (token,)).fetchone()
    con.close()
    if not row:
        abort(404)
    if row["expires_at"] and datetime.fromisoformat(row["expires_at"]) < datetime.now():
        return render_template("expired.html", file=row), 410
    return send_from_directory(UPLOAD_FOLDER, row["stored_name"], as_attachment=True, download_name=row["original_name"])

@app.route("/download/<int:file_id>")
@login_required
def download_owned(file_id):
    con = db()
    row = con.execute("SELECT * FROM files WHERE id=? AND owner_id=?", (file_id, session["user_id"])).fetchone()
    if not row:
        con.close()
        abort(404)
    if row["expires_at"] and datetime.fromisoformat(row["expires_at"]) < datetime.now():
        con.close()
        return render_template("expired.html", file=row), 410
    con.execute("UPDATE files SET downloads=downloads+1 WHERE id=?", (file_id,))
    con.commit()
    con.close()
    return send_from_directory(UPLOAD_FOLDER, row["stored_name"], as_attachment=True, download_name=row["original_name"])

@app.route("/admin")
@admin_required
def admin():
    con = db()
    users = con.execute("SELECT id,username,is_admin,created_at FROM users ORDER BY id DESC").fetchall()
    files = con.execute("""SELECT files.*, users.username AS owner
                           FROM files JOIN users ON users.id=files.owner_id
                           ORDER BY files.id DESC""").fetchall()
    totals = {
        "users": con.execute("SELECT COUNT(*) FROM users").fetchone()[0],
        "files": con.execute("SELECT COUNT(*) FROM files").fetchone()[0],
        "downloads": con.execute("SELECT COALESCE(SUM(downloads),0) FROM files").fetchone()[0]
    }
    con.close()
    return render_template("admin.html", users=users, files=files, totals=totals)

@app.route("/admin/users/delete/<int:user_id>", methods=["POST"])
@admin_required
def admin_delete_user(user_id):
    if user_id == session["user_id"]:
        flash("Apne aap ko delete nahi kar sakte.", "error")
        return redirect(url_for("admin"))
    con = db()
    rows = con.execute("SELECT stored_name FROM files WHERE owner_id=?", (user_id,)).fetchall()
    for r in rows:
        try: os.remove(os.path.join(UPLOAD_FOLDER, r["stored_name"]))
        except FileNotFoundError: pass
    con.execute("DELETE FROM files WHERE owner_id=?", (user_id,))
    con.execute("DELETE FROM users WHERE id=?", (user_id,))
    con.commit()
    con.close()
    flash("User deleted.", "success")
    return redirect(url_for("admin"))

@app.route("/admin/files/delete/<int:file_id>", methods=["POST"])
@admin_required
def admin_delete_file(file_id):
    con = db()
    row = con.execute("SELECT stored_name FROM files WHERE id=?", (file_id,)).fetchone()
    if row:
        try: os.remove(os.path.join(UPLOAD_FOLDER, row["stored_name"]))
        except FileNotFoundError: pass
        con.execute("DELETE FROM files WHERE id=?", (file_id,))
        con.commit()
    con.close()
    flash("File deleted by admin.", "success")
    return redirect(url_for("admin"))

@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="Access denied"), 403

@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Page or file not found"), 404

if __name__ == "__main__":
    init_db()
    print("\n=== FileShare Advanced ===")
    print("Local:  http://127.0.0.1:8080")
    print("LAN:    http://0.0.0.0:8080")
    print("Default admin: admin / admin123")
    app.run(host="0.0.0.0", port=8080, debug=False)
