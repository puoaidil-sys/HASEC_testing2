"""
HASEC database layer.

Uses SQLite by default so the whole system runs with zero external
dependencies. The SQL in here is plain, portable ANSI-ish SQL, so if you
want to point this at real MySQL for production, you mainly need to:
  1. `pip install pymysql`
  2. Replace `get_conn()` below with a pymysql connection
  3. Change `?` placeholders to `%s`
Everything else (routes, client, logic) stays the same.
"""
import sqlite3
import os
import secrets
from datetime import datetime

DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "hasec.db"))


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = get_conn()
    c = conn.cursor()
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',   -- 'user' or 'admin'
            active INTEGER NOT NULL DEFAULT 1,   -- 1 = enabled, 0 = disabled by admin
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            hostname TEXT NOT NULL,
            mac_address TEXT NOT NULL,
            bios_serial TEXT NOT NULL,
            fingerprint TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',  -- pending / approved / denied
            registered_at TEXT NOT NULL,
            reviewed_at TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS access_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            device_id INTEGER,
            username_attempted TEXT,
            result TEXT NOT NULL,     -- granted / denied_credentials / denied_device / pending_device
            ip_address TEXT,
            timestamp TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            original_filename TEXT NOT NULL,
            stored_filename TEXT UNIQUE NOT NULL,
            filesize INTEGER NOT NULL,
            content_type TEXT,
            uploaded_at TEXT NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
        """
    )
    conn.commit()

    # Admin account.
    #  - If HASEC_ADMIN_PASSWORD is set (Railway -> Variables), the admin
    #    account is created/updated with that password on every start.
    #  - Otherwise, if no admin exists yet, one is created with a RANDOM
    #    password that is printed once in the server log (no more admin123).
    from werkzeug.security import generate_password_hash
    env_pw = os.environ.get("HASEC_ADMIN_PASSWORD")
    admin = c.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()
    if env_pw:
        if admin:
            c.execute("UPDATE users SET password_hash = ?, role = 'admin', active = 1 WHERE id = ?",
                      (generate_password_hash(env_pw), admin["id"]))
        else:
            c.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                ("admin", generate_password_hash(env_pw), "admin", datetime.utcnow().isoformat()),
            )
        conn.commit()
    else:
        c.execute("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'")
        if c.fetchone()["n"] == 0:
            pw = secrets.token_urlsafe(12)
            c.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                ("admin", generate_password_hash(pw), "admin", datetime.utcnow().isoformat()),
            )
            conn.commit()
            print(f"HASEC: created admin account -> username: admin / password: {pw}  (set HASEC_ADMIN_PASSWORD to choose your own)")
    conn.close()


def log_access(user_id, device_id, username_attempted, result, ip_address):
    conn = get_conn()
    conn.execute(
        "INSERT INTO access_logs (user_id, device_id, username_attempted, result, ip_address, timestamp) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, device_id, username_attempted, result, ip_address, datetime.utcnow().isoformat()),
    )
    conn.commit()
    conn.close()
