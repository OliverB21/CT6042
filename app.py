"""
UniConnect - University Social Platform
========================================
A simple university social media app built with Flask.
"""

import os
import re
import ctypes
import sqlite3
from time import time as _time
from collections import defaultdict
from flask import (
    Flask, request, render_template, redirect,
    url_for, session, flash, send_from_directory, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

ALLOWED_EXTENSIONS = {"pdf", "doc", "docx", "txt", "png", "jpg", "jpeg", "pptx", "xlsx", "csv", "zip"}

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

app = Flask(__name__)
app.secret_key = "uniconnect2026"
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16 MB upload limit

DATABASE = "uniconnect.db"
UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

# Rate limiting: track failed login attempts per IP
login_attempts = defaultdict(list)  # { ip: [timestamp, ...] }
MAX_ATTEMPTS = 3
LOCKOUT_WINDOW = 30  # seconds


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    c = conn.cursor()

    c.execute("DROP TABLE IF EXISTS users")
    c.execute("DROP TABLE IF EXISTS posts")
    c.execute("DROP TABLE IF EXISTS files")

    c.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            display_name TEXT NOT NULL,
            bio TEXT DEFAULT '',
            major TEXT DEFAULT '',
            year TEXT DEFAULT '',
            avatar TEXT DEFAULT 'default.png',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    """)

    c.execute("""
        CREATE TABLE posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            content TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    c.execute("""
        CREATE TABLE files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            filename TEXT NOT NULL,
            original_name TEXT NOT NULL,
            description TEXT DEFAULT '',
            uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    """)

    # Seed users (hashed passwords)
    users = [
        ("jsmith", generate_password_hash("password123"), "Jordan Smith", "CS student, coffee addict", "Computer Science BSc", "Second Year"),
        ("emilyr", generate_password_hash("emily2026"), "Emily Robinson", "Studying biology & loving uni life", "Biology BSc", "First Year"),
        ("admin", generate_password_hash("admin"), "System Admin", "UniConnect Administrator", "Staff", "N/A"),
        ("mkhan", generate_password_hash("mohammed1"), "Mohammed Khan", "Engineering student. Up the uni!", "Mechanical Engineering MEng", "Final Year"),
        ("lisap", generate_password_hash("lisa1234"), "Lisa Parker", "Art history nerd", "History of Art BA", "Third Year"),
        ("tereseb", generate_password_hash("tesebuk"), "Teresė Bukytė", "Programmer", "Computer Science BSc", "First Year"),
    ]
    for u in users:
        c.execute(
            "INSERT INTO users (username, password, display_name, bio, major, year) VALUES (?,?,?,?,?,?)", u
        )

    # Seed posts
    posts = [
        (1, "Anyone else struggling with Dr. Miller's algorithms coursework?"),
        (2, "The cherry blossoms on campus are gorgeous this week!"),
        (4, "Final year project presentations next Friday - wish me luck!"),
        (1, "Free pizza in the CS common room right now, first come first served"),
        (5, "Just submitted my dissertation proposal. Feeling relieved!"),
        (3, "Reminder: Campus network maintenance this Saturday 10pm-2am."),
        (2, "Study group for organic chemistry - meet at the library room 204 tonight at 7."),
    ]
    for p in posts:
        c.execute("INSERT INTO posts (user_id, content) VALUES (?,?)", p)

    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------
def current_user():
    if "user_id" not in session:
        return None
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
    conn.close()
    return user


def login_required(f):
    from functools import wraps
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


@app.context_processor
def inject_user():
    return dict(current_user=current_user())


# ---------------------------------------------------------------------------
# Home – Feed
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    conn = get_db()
    posts = conn.execute("""
        SELECT posts.*, users.display_name, users.username, users.avatar, users.major
        FROM posts JOIN users ON posts.user_id = users.id
        ORDER BY posts.id DESC
    """).fetchall()
    conn.close()
    return render_template("feed.html", posts=posts)


# ---------------------------------------------------------------------------
# Login  (Vuln B – SQL Injection | Vuln D – Insecure Auth)
# ---------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr

        now = _time()
        login_attempts[ip] = [t for t in login_attempts[ip] if now - t < LOCKOUT_WINDOW]

        if len(login_attempts[ip]) >= MAX_ATTEMPTS:
            remaining = int(LOCKOUT_WINDOW - (now - login_attempts[ip][0]))
            flash(f"Too many login attempts. Please try again in {remaining} seconds.", "error")
            return render_template("login.html")

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        conn = get_db()
        try:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        except Exception:
            user = None
        conn.close()

        if user and check_password_hash(user["password"], password):
            login_attempts[ip] = []  # Clear on success
            session["user_id"] = user["id"]
            flash(f"Welcome back, {user['display_name']}!", "success")
            return redirect(url_for("index"))
        else:
            login_attempts[ip].append(now)
            attempts_left = MAX_ATTEMPTS - len(login_attempts[ip])
            if attempts_left > 0:
                flash(f"Invalid username or password. {attempts_left} attempt{'s' if attempts_left != 1 else ''} remaining.", "error")
            else:
                flash(f"Too many login attempts. Please try again in {LOCKOUT_WINDOW} seconds.", "error")

    return render_template("login.html")


# ---------------------------------------------------------------------------
# Register (Vuln D – plaintext password storage)
# ---------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        display_name = request.form.get("display_name", "").strip()
        major = request.form.get("major", "").strip()
        year = request.form.get("year", "")

        if not username or not password or not display_name:
            flash("All required fields must be filled.", "error")
            return render_template("register.html")

        # Password complexity check
        pw_errors = []
        if len(password) < 12:
            pw_errors.append("at least 12 characters long")
        if not re.search(r"[A-Z]", password):
            pw_errors.append("an uppercase letter")
        if not re.search(r"[a-z]", password):
            pw_errors.append("a lowercase letter")
        if not re.search(r"[0-9]", password):
            pw_errors.append("a number")
        if not re.search(r"[^A-Za-z0-9]", password):
            pw_errors.append("a symbol")
        if pw_errors:
            flash("Password must contain: " + ", ".join(pw_errors) + ".", "error")
            return render_template("register.html")

        conn = get_db()
        existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            flash("Username already taken.", "error")
            conn.close()
            return render_template("register.html")

        conn.execute(
            "INSERT INTO users (username, password, display_name, major, year) VALUES (?,?,?,?,?)",
            (username, generate_password_hash(password), display_name, major, year),
        )
        conn.commit()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()

        session["user_id"] = user["id"]
        flash("Account created! Welcome to UniConnect.", "success")
        return redirect(url_for("index"))

    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You've been logged out.", "info")
    return redirect(url_for("login"))


# ---------------------------------------------------------------------------
# Profile (Vuln C – XSS via bio rendered unescaped)
# ---------------------------------------------------------------------------
@app.route("/profile/<username>")
def profile(username):
    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user:
        abort(404)
    posts = conn.execute(
        "SELECT * FROM posts WHERE user_id = ? ORDER BY id DESC", (user["id"],)
    ).fetchall()
    conn.close()
    return render_template("profile.html", profile_user=user, posts=posts)


@app.route("/edit-profile", methods=["GET", "POST"])
@login_required
def edit_profile():
    if request.method == "POST":
        display_name = request.form.get("display_name", "").strip()
        bio = request.form.get("bio", "")
        major = request.form.get("major", "").strip()
        year = request.form.get("year", "")

        conn = get_db()
        conn.execute(
            "UPDATE users SET display_name=?, bio=?, major=?, year=? WHERE id=?",
            (display_name, bio, major, year, session["user_id"]),
        )
        conn.commit()
        conn.close()

        flash("Profile updated.", "success")
        user = current_user()
        return redirect(url_for("profile", username=user["username"]))

    return render_template("edit_profile.html")


# ---------------------------------------------------------------------------
# New Post (Vuln C – XSS via post content rendered unescaped)
# ---------------------------------------------------------------------------
@app.route("/post", methods=["POST"])
@login_required
def new_post():
    content = request.form.get("content", "").strip()
    if content:
        conn = get_db()
        conn.execute(
            "INSERT INTO posts (user_id, content) VALUES (?,?)",
            (session["user_id"], content),
        )
        conn.commit()
        conn.close()
    return redirect(url_for("index"))


# ---------------------------------------------------------------------------
# Search (Vuln A – Buffer Overflow via ctypes processing)
# ---------------------------------------------------------------------------
@app.route("/search")
def search():
    query = request.args.get("q", "").strip()
    results = []
    overflow_info = None

    if query:
        # Simulate a realistic buffer overflow with adjacent memory corruption.
        # Two buffers are allocated side-by-side: a 64-byte "input" buffer and
        # a 32-byte "canary" buffer that holds a known sentinel value.
        # If the input exceeds 64 bytes, memmove writes past the first buffer
        # and corrupts the canary — demonstrating real memory corruption.
        buf_size = 64
        canary_size = 32
        canary_value = b"SAFE_CANARY_1234567890ABCDEF!!!!"  # exactly 32 bytes

        # Allocate a single contiguous block and carve two regions from it
        block = ctypes.create_string_buffer(buf_size + canary_size)

        # Place canary sentinel in the second half
        canary_ptr = ctypes.addressof(block) + buf_size
        ctypes.memmove(canary_ptr, canary_value, canary_size)

        # Read canary BEFORE the copy
        canary_before = ctypes.string_at(canary_ptr, canary_size)

        # Copy user input into the first region — truncate to buf_size to prevent overflow
        encoded = query.encode("utf-8")
        was_truncated = len(encoded) > buf_size
        copy_len = min(len(encoded), buf_size)
        ctypes.memmove(ctypes.addressof(block), encoded, copy_len)

        # Read canary AFTER the copy
        canary_after = ctypes.string_at(canary_ptr, canary_size)

        overflow_info = {
            "input_len": len(encoded),
            "buf_size": buf_size,
            "truncated": was_truncated,
            "copy_len": copy_len,
            "bytes_truncated": max(0, len(encoded) - buf_size),
            "canary_before": canary_before.hex(),
            "canary_after": canary_after.hex(),
            "canary_before_ascii": canary_before.decode("ascii", errors="replace"),
            "canary_after_ascii": canary_after.decode("ascii", errors="replace"),
            "corrupted": canary_before != canary_after,
        }

        conn = get_db()
        results = conn.execute(
            "SELECT * FROM users WHERE display_name LIKE ? OR username LIKE ? OR major LIKE ?",
            (f"%{query}%", f"%{query}%", f"%{query}%"),
        ).fetchall()
        conn.close()

    return render_template("search.html", query=query, results=results, overflow=overflow_info)


# ---------------------------------------------------------------------------
# Resources / File sharing (Vuln E – Insecure File Handling)
# ---------------------------------------------------------------------------
@app.route("/resources", methods=["GET", "POST"])
@login_required
def resources():
    if request.method == "POST":
        f = request.files.get("file")
        description = request.form.get("description", "")

        if f and f.filename:
            if not allowed_file(f.filename):
                flash("File type not allowed. Permitted: " + ", ".join(sorted(ALLOWED_EXTENSIONS)), "error")
                return redirect(url_for("resources"))

            filename = secure_filename(f.filename)
            if not filename:
                flash("Invalid filename.", "error")
                return redirect(url_for("resources"))

            # Avoid overwrites by prepending a timestamp
            save_name = f"{int(_time())}_{filename}"
            f.save(os.path.join(UPLOAD_DIR, save_name))

            conn = get_db()
            conn.execute(
                "INSERT INTO files (user_id, filename, original_name, description) VALUES (?,?,?,?)",
                (session["user_id"], save_name, filename, description),
            )
            conn.commit()
            conn.close()
            flash("File uploaded successfully.", "success")
        else:
            flash("No file selected.", "error")

        return redirect(url_for("resources"))

    conn = get_db()
    files = conn.execute("""
        SELECT files.*, users.display_name FROM files
        JOIN users ON files.user_id = users.id
        ORDER BY files.id DESC
    """).fetchall()
    conn.close()
    return render_template("resources.html", files=files)


@app.route("/download")
@login_required
def download():
    filename = request.args.get("file", "")
    if not filename:
        abort(400)

    # Sanitise: resolve the real path and ensure it stays inside UPLOAD_DIR
    safe_name = secure_filename(filename)
    if not safe_name:
        abort(400)

    filepath = os.path.realpath(os.path.join(UPLOAD_DIR, safe_name))
    upload_root = os.path.realpath(UPLOAD_DIR)

    if not filepath.startswith(upload_root + os.sep):
        abort(403)  # path traversal attempt blocked

    return send_from_directory(UPLOAD_DIR, safe_name, as_attachment=True)


# ---------------------------------------------------------------------------
# Members
# ---------------------------------------------------------------------------
@app.route("/members")
def members():
    conn = get_db()
    users = conn.execute("SELECT * FROM users ORDER BY display_name").fetchall()
    conn.close()
    return render_template("members.html", users=users)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)
