"""
HASEC - Hardware-Assisted Security Enforcement Controller
Flask backend: API for the desktop client + web-based admin dashboard +
file storage portal.
"""
import os
import secrets
import uuid
from flask import (
    Flask, request, jsonify, session, redirect, url_for, render_template,
    send_from_directory, flash,
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from werkzeug.exceptions import RequestEntityTooLarge
from datetime import datetime
from functools import wraps
from itsdangerous import URLSafeTimedSerializer
import db

app = Flask(__name__)
# In production, set HASEC_SECRET_KEY to a long random value (e.g.
# `python3 -c "import secrets; print(secrets.token_hex(32))"`) instead of
# relying on this placeholder -- anyone who knows the secret key can forge
# login sessions.
_env_key = os.environ.get("HASEC_SECRET_KEY")
if not _env_key:
    print("WARNING: HASEC_SECRET_KEY is not set -- using a random key for this run "
          "(sessions reset on every restart). Set it in Railway -> Variables.")
app.secret_key = _env_key or secrets.token_hex(32)

# Short-lived, single-use tokens that prove "this request came from an APPROVED
# device via the HASEC desktop client". Used to open the file portal.
SSO_MAX_AGE_SECONDS = 60
_sso = URLSafeTimedSerializer(app.secret_key, salt="hasec-portal-sso")
_used_sso_nonces = {}   # nonce -> expiry (per-process; fine for a single gunicorn worker)

# ---------------------------------------------------------------------------
# File storage portal settings
# ---------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.environ.get("UPLOAD_DIR", os.path.join(BASE_DIR, "uploads"))
os.makedirs(UPLOAD_DIR, exist_ok=True)

# Extensions the portal accepts. Add/remove whatever you like.
ALLOWED_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "txt", "csv", "png", "jpg", "jpeg", "gif", "zip",
}
MAX_FILE_SIZE_MB = 25
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE_MB * 1024 * 1024

# If True, a non-admin user must already have at least one HASEC-APPROVED
# device before the file portal will let them log in -- i.e. the portal
# inherits HASEC's own hardware-approval security model instead of being
# protected by a password alone. Admin accounts always get in. Set this
# to False if you'd rather let any active HASEC account use the portal
# regardless of device-approval status.
REQUIRE_APPROVED_DEVICE_FOR_PORTAL = True


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("admin_id"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper


def portal_login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("portal_user_id"):
            return redirect(url_for("portal_login"))
        return f(*args, **kwargs)
    return wrapper


def get_client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr)


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@app.errorhandler(RequestEntityTooLarge)
def handle_large_file(e):
    flash(f"That file is larger than the {MAX_FILE_SIZE_MB} MB limit.", "error")
    return redirect(request.referrer or url_for("portal_login"))


# ---------------------------------------------------------------------------
# Client-facing API
# ---------------------------------------------------------------------------
@app.route("/api/register", methods=["POST"])
def api_register():
    """Create a new user account (username/password)."""
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    if not username or not password:
        return jsonify(ok=False, message="Username and password required."), 400

    conn = db.get_conn()
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, 'user', ?)",
            (username, generate_password_hash(password), datetime.utcnow().isoformat()),
        )
        conn.commit()
        return jsonify(ok=True, message="Account created. You can now log in.")
    except Exception:
        return jsonify(ok=False, message="Username already exists."), 409
    finally:
        conn.close()


@app.route("/api/access-request", methods=["POST"])
def api_access_request():
    """
    Core HASEC flow: verify credentials + verify hardware fingerprint.
    Body: { username, password, hostname, mac_address, bios_serial, fingerprint }
    """
    data = request.get_json(force=True)
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    hostname = data.get("hostname") or "unknown"
    mac_address = data.get("mac_address") or "unknown"
    bios_serial = data.get("bios_serial") or "unknown"
    fingerprint = data.get("fingerprint") or ""
    ip = get_client_ip()

    conn = db.get_conn()
    user_row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    # 1. Credential check
    if not user_row or not check_password_hash(user_row["password_hash"], password):
        db.log_access(user_row["id"] if user_row else None, None, username, "denied_credentials", ip)
        conn.close()
        return jsonify(ok=False, status="denied_credentials", message="Invalid username or password."), 401

    # 1b. Account status check (admin can disable an account from the dashboard)
    if not user_row["active"]:
        db.log_access(user_row["id"], None, username, "denied_account_disabled", ip)
        conn.close()
        return jsonify(ok=False, status="denied_account_disabled", message="This account has been disabled by an administrator."), 403

    user_id = user_row["id"]

    # 2. Hardware device check
    device_row = conn.execute(
        "SELECT * FROM devices WHERE fingerprint = ? AND user_id = ?", (fingerprint, user_id)
    ).fetchone()

    if device_row is None:
        # First time seeing this device for this user -> register as pending
        conn.execute(
            "INSERT INTO devices (user_id, hostname, mac_address, bios_serial, fingerprint, status, registered_at) "
            "VALUES (?, ?, ?, ?, ?, 'pending', ?)",
            (user_id, hostname, mac_address, bios_serial, fingerprint, datetime.utcnow().isoformat()),
        )
        conn.commit()
        new_device_id = conn.execute(
            "SELECT id FROM devices WHERE fingerprint = ?", (fingerprint,)
        ).fetchone()["id"]
        db.log_access(user_id, new_device_id, username, "pending_device", ip)
        conn.close()
        return jsonify(
            ok=False,
            status="pending_device",
            message="New device detected. Registered and awaiting administrator approval.",
        ), 403

    status = device_row["status"]
    if status == "approved":
        db.log_access(user_id, device_row["id"], username, "granted", ip)
        conn.close()
        token = _sso.dumps({"uid": user_id, "did": device_row["id"], "n": secrets.token_hex(8)})
        return jsonify(ok=True, status="granted", token=token,
                       message=f"Access granted. Welcome, {username}.")
    elif status == "pending":
        db.log_access(user_id, device_row["id"], username, "pending_device", ip)
        conn.close()
        return jsonify(ok=False, status="pending_device", message="Device still awaiting admin approval."), 403
    else:  # denied
        db.log_access(user_id, device_row["id"], username, "denied_device", ip)
        conn.close()
        return jsonify(ok=False, status="denied_device", message="This device has been denied access."), 403


# ---------------------------------------------------------------------------
# Admin web dashboard
# ---------------------------------------------------------------------------
@app.route("/", methods=["GET"])
def index():
    return redirect(url_for("dashboard") if session.get("admin_id") else url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        conn = db.get_conn()
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? AND role = 'admin'", (username,)
        ).fetchone()
        conn.close()
        if row and row["active"] and check_password_hash(row["password_hash"], password):
            session["admin_id"] = row["id"]
            session["admin_username"] = row["username"]
            return redirect(url_for("dashboard"))
        error = "Invalid admin credentials."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@admin_required
def dashboard():
    conn = db.get_conn()
    pending = conn.execute(
        "SELECT devices.*, users.username FROM devices JOIN users ON devices.user_id = users.id "
        "WHERE devices.status = 'pending' ORDER BY registered_at DESC"
    ).fetchall()
    stats = {
        "total_devices": conn.execute("SELECT COUNT(*) n FROM devices").fetchone()["n"],
        "pending": conn.execute("SELECT COUNT(*) n FROM devices WHERE status='pending'").fetchone()["n"],
        "approved": conn.execute("SELECT COUNT(*) n FROM devices WHERE status='approved'").fetchone()["n"],
        "denied": conn.execute("SELECT COUNT(*) n FROM devices WHERE status='denied'").fetchone()["n"],
        "total_users": conn.execute("SELECT COUNT(*) n FROM users").fetchone()["n"],
        "access_attempts": conn.execute("SELECT COUNT(*) n FROM access_logs").fetchone()["n"],
        "total_files": conn.execute("SELECT COUNT(*) n FROM files").fetchone()["n"],
    }
    recent_logs = conn.execute(
        "SELECT access_logs.*, devices.hostname FROM access_logs "
        "LEFT JOIN devices ON access_logs.device_id = devices.id "
        "ORDER BY timestamp DESC LIMIT 15"
    ).fetchall()
    conn.close()
    return render_template(
        "dashboard.html", pending=pending, stats=stats, recent_logs=recent_logs, admin=session.get("admin_username")
    )


@app.route("/devices")
@admin_required
def devices():
    conn = db.get_conn()
    all_devices = conn.execute(
        "SELECT devices.*, users.username FROM devices JOIN users ON devices.user_id = users.id "
        "ORDER BY registered_at DESC"
    ).fetchall()
    conn.close()
    return render_template("devices.html", devices=all_devices, admin=session.get("admin_username"))


@app.route("/devices/<int:device_id>/<action>", methods=["POST"])
@admin_required
def review_device(device_id, action):
    if action not in ("approve", "deny"):
        return redirect(url_for("devices"))
    new_status = "approved" if action == "approve" else "denied"
    conn = db.get_conn()
    conn.execute(
        "UPDATE devices SET status = ?, reviewed_at = ? WHERE id = ?",
        (new_status, datetime.utcnow().isoformat(), device_id),
    )
    conn.commit()
    conn.close()
    return redirect(request.referrer or url_for("dashboard"))


@app.route("/users")
@admin_required
def users():
    conn = db.get_conn()
    all_users = conn.execute(
        "SELECT users.*, "
        "(SELECT COUNT(*) FROM devices WHERE devices.user_id = users.id) AS device_count "
        "FROM users ORDER BY created_at DESC"
    ).fetchall()
    conn.close()
    return render_template(
        "users.html", users=all_users, admin=session.get("admin_username"),
        session_admin_id=session.get("admin_id")
    )


@app.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@admin_required
def toggle_user_active(user_id):
    conn = db.get_conn()
    row = conn.execute("SELECT active, role FROM users WHERE id = ?", (user_id,)).fetchone()
    if row:
        if row["role"] == "admin" and user_id == session.get("admin_id"):
            # Don't let an admin disable their own currently-logged-in account
            conn.close()
            return redirect(url_for("users"))
        new_active = 0 if row["active"] else 1
        conn.execute("UPDATE users SET active = ? WHERE id = ?", (new_active, user_id))
        conn.commit()
    conn.close()
    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def delete_user(user_id):
    if user_id == session.get("admin_id"):
        return redirect(url_for("users"))
    conn = db.get_conn()
    # Clean up any files this user uploaded through the file storage portal
    for f in conn.execute("SELECT stored_filename FROM files WHERE user_id = ?", (user_id,)).fetchall():
        try:
            os.remove(os.path.join(UPLOAD_DIR, f["stored_filename"]))
        except OSError:
            pass
    conn.execute("DELETE FROM files WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM devices WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/reset-password", methods=["POST"])
@admin_required
def reset_user_password(user_id):
    new_password = request.form.get("new_password", "").strip()
    if not new_password:
        return redirect(url_for("users"))
    conn = db.get_conn()
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password), user_id),
    )
    conn.commit()
    conn.close()
    return redirect(url_for("users"))


@app.route("/logs")
@admin_required
def logs():
    conn = db.get_conn()
    all_logs = conn.execute(
        "SELECT access_logs.*, devices.hostname FROM access_logs "
        "LEFT JOIN devices ON access_logs.device_id = devices.id "
        "ORDER BY timestamp DESC LIMIT 300"
    ).fetchall()
    conn.close()
    return render_template("logs.html", logs=all_logs, admin=session.get("admin_username"))


# ---------------------------------------------------------------------------
# File storage portal — logs in with the same HASEC user accounts.
# There is no separate portal sign-up: accounts still only get created
# through the desktop client's "Create Account" button, so there's a
# single source of truth for who has a HASEC account.
# ---------------------------------------------------------------------------
@app.route("/portal/login", methods=["GET", "POST"])
def portal_login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        conn = db.get_conn()
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if not row or not check_password_hash(row["password_hash"], password):
            error = "Invalid username or password."
        elif not row["active"]:
            error = "This account has been disabled by an administrator."
        elif REQUIRE_APPROVED_DEVICE_FOR_PORTAL and row["role"] != "admin":
            # A browser can't prove which laptop it is, so a password alone is NOT
            # enough for normal users. They must sign in through the HASEC desktop
            # client, which opens the portal via /portal/sso on an approved device.
            error = ("Password login is disabled for this portal. Sign in with the HASEC "
                     "desktop client from an approved device -- it will open the portal for you.")

        if error is None:
            session["portal_user_id"] = row["id"]
            session["portal_username"] = row["username"]
            conn.close()
            return redirect(url_for("portal"))
        conn.close()
    return render_template("portal_login.html", error=error)


@app.route("/portal/sso")
def portal_sso():
    """Open the portal using a token issued by /api/access-request (approved device only)."""
    token = request.args.get("token", "")
    try:
        data = _sso.loads(token, max_age=SSO_MAX_AGE_SECONDS)
    except Exception:
        return render_template("portal_login.html",
                               error="Link is invalid or expired. Sign in again from the HASEC desktop client."), 403

    now = datetime.utcnow().timestamp()
    for k in [k for k, exp in _used_sso_nonces.items() if exp < now]:
        _used_sso_nonces.pop(k, None)
    nonce = data.get("n")
    if not nonce or nonce in _used_sso_nonces:
        return render_template("portal_login.html",
                               error="This link was already used. Sign in again from the HASEC desktop client."), 403
    _used_sso_nonces[nonce] = now + SSO_MAX_AGE_SECONDS + 5

    conn = db.get_conn()
    row = conn.execute(
        "SELECT users.id, users.username, users.active FROM devices "
        "JOIN users ON users.id = devices.user_id "
        "WHERE devices.id = ? AND devices.user_id = ? AND devices.status = 'approved'",
        (data.get("did"), data.get("uid")),
    ).fetchone()
    conn.close()
    if not row or not row["active"]:
        return render_template("portal_login.html",
                               error="This device is no longer approved, or the account is disabled."), 403
    session["portal_user_id"] = row["id"]
    session["portal_username"] = row["username"]
    return redirect(url_for("portal"))


@app.route("/portal/logout")
def portal_logout():
    session.pop("portal_user_id", None)
    session.pop("portal_username", None)
    return redirect(url_for("portal_login"))


@app.route("/portal")
@portal_login_required
def portal():
    conn = db.get_conn()
    files = conn.execute(
        "SELECT * FROM files WHERE user_id = ? ORDER BY uploaded_at DESC",
        (session["portal_user_id"],),
    ).fetchall()
    conn.close()
    return render_template(
        "portal.html", files=files, portal_username=session["portal_username"],
        allowed_extensions=", ".join(sorted(ALLOWED_EXTENSIONS)), max_size_mb=MAX_FILE_SIZE_MB,
    )


@app.route("/portal/upload", methods=["POST"])
@portal_login_required
def portal_upload():
    file = request.files.get("file")
    if not file or file.filename == "":
        flash("Choose a file first.", "error")
        return redirect(url_for("portal"))
    if not allowed_file(file.filename):
        flash("That file type isn't allowed.", "error")
        return redirect(url_for("portal"))

    original_name = secure_filename(file.filename)
    stored_name = f"{uuid.uuid4().hex}_{original_name}"
    stored_path = os.path.join(UPLOAD_DIR, stored_name)
    file.save(stored_path)
    size = os.path.getsize(stored_path)

    conn = db.get_conn()
    conn.execute(
        "INSERT INTO files (user_id, original_filename, stored_filename, filesize, content_type, uploaded_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (session["portal_user_id"], original_name, stored_name, size, file.content_type,
         datetime.utcnow().isoformat()),
    )
    conn.commit()
    conn.close()
    flash(f'Uploaded "{original_name}".', "success")
    return redirect(url_for("portal"))


@app.route("/portal/download/<int:file_id>")
@portal_login_required
def portal_download(file_id):
    conn = db.get_conn()
    row = conn.execute(
        "SELECT * FROM files WHERE id = ? AND user_id = ?",
        (file_id, session["portal_user_id"]),
    ).fetchone()
    conn.close()
    if not row:
        return "File not found", 404
    return send_from_directory(
        UPLOAD_DIR, row["stored_filename"], as_attachment=True, download_name=row["original_filename"]
    )


@app.route("/portal/delete/<int:file_id>", methods=["POST"])
@portal_login_required
def portal_delete(file_id):
    conn = db.get_conn()
    row = conn.execute(
        "SELECT * FROM files WHERE id = ? AND user_id = ?",
        (file_id, session["portal_user_id"]),
    ).fetchone()
    if row:
        try:
            os.remove(os.path.join(UPLOAD_DIR, row["stored_filename"]))
        except OSError:
            pass
        conn.execute("DELETE FROM files WHERE id = ? AND user_id = ?", (file_id, session["portal_user_id"]))
        conn.commit()
    conn.close()
    return redirect(url_for("portal"))


# ---------------------------------------------------------------------------
# Admin oversight of everyone's stored files
# ---------------------------------------------------------------------------
@app.route("/admin/files")
@admin_required
def admin_files():
    conn = db.get_conn()
    all_files = conn.execute(
        "SELECT files.*, users.username FROM files JOIN users ON files.user_id = users.id "
        "ORDER BY uploaded_at DESC"
    ).fetchall()
    conn.close()
    return render_template("admin_files.html", files=all_files, admin=session.get("admin_username"))


@app.route("/admin/files/<int:file_id>/download")
@admin_required
def admin_file_download(file_id):
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    conn.close()
    if not row:
        return "File not found", 404
    return send_from_directory(
        UPLOAD_DIR, row["stored_filename"], as_attachment=True, download_name=row["original_filename"]
    )


@app.route("/admin/files/<int:file_id>/delete", methods=["POST"])
@admin_required
def admin_file_delete(file_id):
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if row:
        try:
            os.remove(os.path.join(UPLOAD_DIR, row["stored_filename"]))
        except OSError:
            pass
        conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
        conn.commit()
    conn.close()
    return redirect(url_for("admin_files"))


# Make sure the tables (and the default admin account) exist whenever this
# module is imported -- not only when run directly -- so a production WSGI
# server such as gunicorn (which imports `app` rather than running this
# file as __main__) still has a working database.
db.init_db()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    # Debug mode enables the interactive Werkzeug debugger, which allows
    # arbitrary code execution from the browser if this server is ever
    # reachable publicly -- so it defaults OFF. Set HASEC_DEBUG=1 for local
    # development if you want debug mode + auto-reload back.
    debug_mode = os.environ.get("HASEC_DEBUG", "0") == "1"
    print(f"HASEC server starting -> http://0.0.0.0:{port}")
    print("Admin login -> username: admin (password: HASEC_ADMIN_PASSWORD, or the one printed at first start)")
    print(f"File storage portal -> http://0.0.0.0:{port}/portal/login")
    app.run(host="0.0.0.0", port=port, debug=debug_mode)