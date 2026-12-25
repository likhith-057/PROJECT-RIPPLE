"""Project Ripple: community reporting and transparent hotspot intelligence."""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import time
import uuid
from urllib.parse import urlsplit
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from flask import Flask, jsonify, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.structs import (
    AuthenticatorAttachment,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

ROOT = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("RIPPLE_DATA_DIR", ROOT / "data"))
UPLOAD_DIR = Path(os.environ.get("RIPPLE_UPLOAD_DIR", DATA_DIR / "uploads"))
DB_PATH = Path(os.environ.get("RIPPLE_DATABASE", DATA_DIR / "ripple.sqlite3"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("RIPPLE_SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("RIPPLE_HTTPS", "0") == "1",
)
ADMIN_PASSWORD = os.environ.get("RIPPLE_ADMIN_PASSWORD") or secrets.token_urlsafe(15)
ALLOWED_CATEGORIES = {
    "Waterlogging", "Drainage problems", "Waste accumulation", "Road damage",
    "Streetlight failures", "Public safety hazards", "Other community problems",
}
ALLOWED_STATUSES = {"Submitted", "Under verification", "Verified", "Assigned", "Resolved", "Recurring"}
SEVERITY_LABELS = {1: "Low", 2: "Minor", 3: "Moderate", 4: "High", 5: "Critical"}


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime | None = None) -> str:
    return (value or utc_now()).replace(microsecond=0).isoformat()


def init_db() -> None:
    with db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                passkey_user_handle TEXT UNIQUE,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS passkeys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                credential_id TEXT NOT NULL UNIQUE,
                public_key TEXT NOT NULL,
                sign_count INTEGER NOT NULL DEFAULT 0,
                transports TEXT NOT NULL DEFAULT '[]',
                device_type TEXT,
                backed_up INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_used_at TEXT
            );
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                location TEXT NOT NULL,
                latitude REAL NOT NULL,
                longitude REAL NOT NULL,
                photo_name TEXT,
                occurred_at TEXT NOT NULL,
                severity INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'Submitted',
                verified INTEGER NOT NULL DEFAULT 0,
                is_demo INTEGER NOT NULL DEFAULT 0,
                reporter_id INTEGER REFERENCES users(id),
                created_at TEXT NOT NULL,
                resolved_at TEXT,
                resolution_notes TEXT
            );
            CREATE TABLE IF NOT EXISTS hotspot_reviews (
                hotspot_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS activity_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT NOT NULL,
                item_ref TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TEXT NOT NULL,
                actor TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_incidents_occurred ON incidents(occurred_at);
            CREATE INDEX IF NOT EXISTS idx_incidents_category ON incidents(category);
        """)
        user_columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
        if "passkey_user_handle" not in user_columns:
            conn.execute("ALTER TABLE users ADD COLUMN passkey_user_handle TEXT")
        missing_passkey_handles = conn.execute("SELECT id FROM users WHERE passkey_user_handle IS NULL").fetchall()
        for user in missing_passkey_handles:
            conn.execute("UPDATE users SET passkey_user_handle=? WHERE id=?",
                         (base64url_encode(secrets.token_bytes(32)), user["id"]))
        conn.execute("CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id)")
        incident_columns = {row["name"] for row in conn.execute("PRAGMA table_info(incidents)")}
        if "reporter_id" not in incident_columns:
            conn.execute("ALTER TABLE incidents ADD COLUMN reporter_id INTEGER REFERENCES users(id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_incidents_reporter ON incidents(reporter_id)")
        if conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 0:
            seed_demo_data(conn)


def seed_demo_data(conn: sqlite3.Connection) -> None:
    """Create clearly labelled, reproducible demonstration observations around Bengaluru."""
    import random

    random.seed(27)
    clusters = [
        ("Mahadevapura", 12.9941, 77.6974), ("Koramangala", 12.9352, 77.6245),
        ("Vijayanagar", 12.9719, 77.5350), ("Hebbal", 13.0358, 77.5970),
        ("Whitefield", 12.9698, 77.7500), ("HSR Layout", 12.9116, 77.6389),
    ]
    patterns = [
        ("Waterlogging", "Stagnant water after rain", "Standing water is collecting near a low point in the road."),
        ("Drainage problems", "Drain overflow reported", "Water is backing up from a storm drain and affecting the footpath."),
        ("Waste accumulation", "Waste collection overdue", "Household waste has accumulated beside a public collection point."),
        ("Road damage", "Road surface damage", "A damaged patch is affecting vehicles and people walking nearby."),
        ("Streetlight failures", "Streetlight not working", "A streetlight has remained dark after sunset on this block."),
        ("Public safety hazards", "Obstruction on public path", "An obstruction is making the public path harder to use safely."),
    ]
    now = utc_now()
    for i in range(66):
        area, lat, lon = clusters[(i // 11) % len(clusters)]
        category, title, detail = patterns[(i * 3 + i // 4) % len(patterns)]
        # Tight groups make the demo useful for showing how nearby, recurring reports connect.
        offset_lat = random.uniform(-0.0023, 0.0023)
        offset_lon = random.uniform(-0.0027, 0.0027)
        age_days = random.choice([0, 0, 1, 2, 3, 4, 6, 8, 11, 14, 19, 24, 31, 39, 48, 57])
        happened = now - timedelta(days=age_days, hours=random.randint(0, 22))
        severity = random.choices([1, 2, 3, 4, 5], weights=[8, 18, 36, 28, 10])[0]
        verified = 1 if i % 9 == 0 else 0
        status = "Verified" if verified else random.choice(["Submitted", "Under verification", "Assigned", "Recurring"])
        report_id = f"RPL-DEMO-{i + 1:04d}"
        conn.execute("""INSERT INTO incidents
            (report_id,title,category,description,location,latitude,longitude,occurred_at,severity,status,verified,is_demo,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (report_id, title, category, detail, area, lat + offset_lat, lon + offset_lon,
             iso(happened), severity, status, verified, 1, iso(happened)))


def incident_dict(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data.pop("reporter_id", None)
    data["verified"] = bool(data["verified"])
    data["is_demo"] = bool(data["is_demo"])
    data["severity_label"] = SEVERITY_LABELS.get(data["severity"], "Moderate")
    return data


def distance_km(a: sqlite3.Row | dict, b: sqlite3.Row | dict) -> float:
    r = 6371.0
    lat1, lat2 = math.radians(float(a["latitude"])), math.radians(float(b["latitude"]))
    dlat = lat2 - lat1
    dlon = math.radians(float(b["longitude"]) - float(a["longitude"]))
    h = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(h)))


def make_hotspots(rows: list[sqlite3.Row]) -> list[dict[str, Any]]:
    """DBSCAN-style connected components using a 450 m neighbourhood, min_samples=2."""
    if not rows:
        return []
    remaining = set(range(len(rows)))
    components: list[list[int]] = []
    while remaining:
        seed = remaining.pop()
        component = {seed}
        frontier = [seed]
        while frontier:
            current = frontier.pop()
            neighbours = [idx for idx in list(remaining) if distance_km(rows[current], rows[idx]) <= 0.45]
            for idx in neighbours:
                remaining.remove(idx)
                component.add(idx)
                frontier.append(idx)
        if len(component) >= 2:
            components.append(sorted(component))

    hotspots: list[dict[str, Any]] = []
    with db() as conn:
        for indexes in components:
            incidents = [incident_dict(rows[i]) for i in indexes]
            report_ids = sorted(item["report_id"] for item in incidents)
            hotspot_id = hashlib.sha1("|".join(report_ids).encode("utf-8")).hexdigest()[:12]
            count = len(incidents)
            distinct_days = len({item["occurred_at"][:10] for item in incidents})
            avg_severity = sum(item["severity"] for item in incidents) / count
            verified_count = sum(1 for item in incidents if item["verified"])
            latest = max(item["occurred_at"] for item in incidents)
            age_days = max(0.0, (utc_now() - datetime.fromisoformat(latest)).total_seconds() / 86400)
            density = min(30, count * 5)
            recurrence = min(25, max(0, distinct_days - 1) * 3.5)
            severity_score = avg_severity / 5 * 20
            recency = 15 * math.exp(-age_days / 14)
            verification = verified_count / count * 10
            score = round(min(100, density + recurrence + severity_score + recency + verification))
            priority = "Critical" if score >= 70 else "High" if score >= 45 else "Moderate" if score >= 25 else "Low"
            area_names: dict[str, int] = {}
            categories: dict[str, int] = {}
            for item in incidents:
                area_names[item["location"]] = area_names.get(item["location"], 0) + 1
                categories[item["category"]] = categories.get(item["category"], 0) + 1
            lat = sum(item["latitude"] for item in incidents) / count
            lon = sum(item["longitude"] for item in incidents) / count
            review = conn.execute("SELECT status,note,updated_at FROM hotspot_reviews WHERE hotspot_id=?", (hotspot_id,)).fetchone()
            hotspots.append({
                "id": hotspot_id, "name": max(area_names, key=area_names.get),
                "location": max(area_names, key=area_names.get), "latitude": lat, "longitude": lon,
                "report_count": count, "categories": categories, "ripple_score": score,
                "priority": priority, "first_reported": min(x["occurred_at"] for x in incidents),
                "latest_report": latest, "verified_count": verified_count,
                "verification_status": "Verified risk" if verified_count else "Potential hotspot",
                "review_status": review["status"] if review else "New",
                "review_note": review["note"] if review else "",
                "reports": sorted(incidents, key=lambda x: x["occurred_at"], reverse=True),
            })
    return sorted(hotspots, key=lambda item: item["ripple_score"], reverse=True)


def log_activity(conn: sqlite3.Connection, action: str, item_ref: str, details: str) -> None:
    conn.execute("INSERT INTO activity_log(action,item_ref,details,created_at,actor) VALUES (?,?,?,?,?)",
                 (action, item_ref, details, iso(), session.get("admin_user", "admin")))


def admin_required() -> bool:
    return bool(session.get("admin_user"))


def reporter_id() -> int | None:
    value = session.get("reporter_id")
    return value if isinstance(value, int) else None


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/health")
def health():
    return jsonify({"status": "ok", "service": "Project Ripple"})


@app.get("/uploads/<path:filename>")
def uploaded_file(filename: str):
    from flask import send_from_directory
    return send_from_directory(UPLOAD_DIR, filename)


@app.get("/api/incidents")
def get_incidents():
    limit = min(500, max(1, request.args.get("limit", 250, type=int)))
    with db() as conn:
        rows = conn.execute("SELECT * FROM incidents ORDER BY occurred_at DESC LIMIT ?", (limit,)).fetchall()
    return jsonify([incident_dict(row) for row in rows])


@app.get("/api/my-reports")
def get_my_reports():
    user_id = reporter_id()
    if user_id is None:
        return jsonify({"error": "Sign in to view your reports."}), 401
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM incidents WHERE reporter_id = ? ORDER BY created_at DESC LIMIT 500",
            (user_id,),
        ).fetchall()
    return jsonify({"reports": [incident_dict(row) for row in rows]})


@app.get("/api/intelligence")
def intelligence():
    window = request.args.get("window", "30d")
    now = utc_now()
    start = now - timedelta(days={"24h": 1, "7d": 7, "30d": 30, "90d": 90}.get(window, 30))
    if window == "custom":
        try:
            start = datetime.fromisoformat(request.args["from"]).replace(tzinfo=ZoneInfo("Asia/Kolkata"))
            end = datetime.fromisoformat(request.args["to"]).replace(tzinfo=ZoneInfo("Asia/Kolkata")) + timedelta(days=1)
        except (KeyError, ValueError):
            return jsonify({"error": "Choose valid start and end dates."}), 400
    else:
        end = now + timedelta(seconds=1)
    category = request.args.get("category", "all")
    query = "SELECT * FROM incidents WHERE occurred_at >= ? AND occurred_at <= ?"
    params: list[Any] = [iso(start), iso(end)]
    if category != "all" and category in ALLOWED_CATEGORIES:
        query += " AND category = ?"
        params.append(category)
    query += " ORDER BY occurred_at DESC"
    with db() as conn:
        rows = conn.execute(query, params).fetchall()
    hotspots = make_hotspots(rows)
    visible_hotspots = hotspots if request.args.get("include_dismissed") == "1" else [item for item in hotspots if item["review_status"] != "Dismissed"]
    return jsonify({"incidents": [incident_dict(row) for row in rows], "hotspots": visible_hotspots, "window": window,
                    "generated_at": iso(), "demo_label": "SIMULATED DEMONSTRATION DATA"})


@app.get("/api/stats")
def stats():
    now = utc_now()
    with db() as conn:
        rows = conn.execute("SELECT * FROM incidents").fetchall()
        all_items = [incident_dict(row) for row in rows]
        hotspots = make_hotspots(rows)
        categories = {name: sum(1 for x in all_items if x["category"] == name) for name in sorted(ALLOWED_CATEGORIES)}
        status_counts = {name: sum(1 for x in all_items if x["status"] == name) for name in sorted(ALLOWED_STATUSES)}
        weeks = []
        for offset in range(7, -1, -1):
            week_start = now - timedelta(days=offset * 7 + 6)
            week_end = now - timedelta(days=offset * 7)
            count = sum(1 for x in all_items if week_start <= datetime.fromisoformat(x["occurred_at"]) <= week_end)
            weeks.append({"label": week_start.strftime("%b %d"), "count": count})
        recent = sorted(all_items, key=lambda x: x["created_at"], reverse=True)[:7]
        resolved = sum(1 for x in all_items if x["status"] == "Resolved")
        verified = sum(1 for x in all_items if x["verified"])
        active_hotspots = [x for x in hotspots if x["review_status"] != "Dismissed"]
        avg_score = round(sum(x["ripple_score"] for x in active_hotspots) / len(active_hotspots)) if active_hotspots else 0
    return jsonify({"total": len(all_items), "verified": verified, "resolved": resolved,
                    "active_hotspots": len(active_hotspots), "avg_ripple_score": avg_score,
                    "categories": categories, "statuses": status_counts, "weekly": weeks,
                    "recent": recent, "hotspots": active_hotspots[:6], "demo_label": "SIMULATED DEMONSTRATION DATA"})


def normalize_email(value: Any) -> str | None:
    email = str(value or "").strip().lower()
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return None
    return email


def base64url_encode(value: bytes) -> str:
    import base64
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def webauthn_rp_id() -> str:
    configured = os.environ.get("RIPPLE_WEBAUTHN_RP_ID")
    return configured or (urlsplit(request.host_url).hostname or "localhost").lower()


def webauthn_origin() -> str:
    return os.environ.get("RIPPLE_WEBAUTHN_ORIGIN") or request.host_url.rstrip("/")


def webauthn_options_payload(options: Any) -> dict[str, Any]:
    return json.loads(options_to_json(options))


def store_passkey_challenge(session_key: str, challenge: str) -> None:
    session[session_key] = {"challenge": challenge, "created_at": int(time.time())}


def consume_passkey_challenge(session_key: str) -> str | None:
    stored = session.pop(session_key, None)
    if not isinstance(stored, dict) or int(stored.get("created_at", 0)) < int(time.time()) - 300:
        return None
    challenge = stored.get("challenge")
    return challenge if isinstance(challenge, str) else None


@app.get("/api/auth/session")
def reporter_session():
    user_id = reporter_id()
    if user_id is None:
        return jsonify({"authenticated": False, "email": None})
    with db() as conn:
        user = conn.execute("SELECT email FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        session.pop("reporter_id", None)
        session.pop("reporter_email", None)
        return jsonify({"authenticated": False, "email": None})
    return jsonify({"authenticated": True, "email": user["email"]})


@app.post("/api/auth/register")
def register_reporter():
    body = request.get_json(silent=True) or {}
    email = normalize_email(body.get("email"))
    password = str(body.get("password", ""))
    if not email:
        return jsonify({"error": "Enter a valid email address."}), 400
    if not 8 <= len(password) <= 128:
        return jsonify({"error": "Choose a password between 8 and 128 characters."}), 400
    try:
        with db() as conn:
            cursor = conn.execute("INSERT INTO users(email,password_hash,passkey_user_handle,created_at) VALUES (?,?,?,?)",
                                  (email, generate_password_hash(password, method="scrypt"),
                                   base64url_encode(secrets.token_bytes(32)), iso()))
            user_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        return jsonify({"error": "An account with that email already exists. Sign in instead."}), 409
    session.clear()
    session["reporter_id"] = user_id
    session["reporter_email"] = email
    return jsonify({"message": "Account created and signed in.", "authenticated": True, "email": email}), 201


@app.post("/api/auth/login")
def login_reporter():
    body = request.get_json(silent=True) or {}
    email = normalize_email(body.get("email"))
    password = str(body.get("password", ""))
    if not email or not password:
        return jsonify({"error": "Enter your email and password."}), 400
    with db() as conn:
        user = conn.execute("SELECT id,email,password_hash FROM users WHERE email=? COLLATE NOCASE", (email,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Email or password is incorrect."}), 401
    session.clear()
    session["reporter_id"] = user["id"]
    session["reporter_email"] = user["email"]
    return jsonify({"message": "Signed in.", "authenticated": True, "email": user["email"]})


@app.get("/api/auth/passkeys")
def reporter_passkeys():
    user_id = reporter_id()
    if user_id is None:
        return jsonify({"error": "Sign in before managing passkeys."}), 401
    with db() as conn:
        count = conn.execute("SELECT COUNT(*) FROM passkeys WHERE user_id=?", (user_id,)).fetchone()[0]
    return jsonify({"count": count})


@app.post("/api/auth/passkeys/register/options")
def passkey_registration_options():
    user_id = reporter_id()
    if user_id is None:
        return jsonify({"error": "Sign in before adding a passkey."}), 401
    with db() as conn:
        user = conn.execute("SELECT id,email,passkey_user_handle FROM users WHERE id=?", (user_id,)).fetchone()
        existing = conn.execute("SELECT credential_id FROM passkeys WHERE user_id=?", (user_id,)).fetchall()
    if not user:
        return jsonify({"error": "Your account could not be found. Sign in again."}), 401
    user_handle = user["passkey_user_handle"]
    if not user_handle:
        user_handle = base64url_encode(secrets.token_bytes(32))
        with db() as conn:
            conn.execute("UPDATE users SET passkey_user_handle=? WHERE id=?", (user_handle, user_id))
    options = generate_registration_options(
        rp_id=webauthn_rp_id(),
        rp_name="Project Ripple",
        user_id=base64url_to_bytes(user_handle),
        user_name=user["email"],
        user_display_name=user["email"],
        authenticator_selection=AuthenticatorSelectionCriteria(
            authenticator_attachment=AuthenticatorAttachment.PLATFORM,
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=base64url_to_bytes(row["credential_id"]))
            for row in existing
        ],
    )
    payload = webauthn_options_payload(options)
    store_passkey_challenge("passkey_registration_challenge", payload["challenge"])
    return jsonify(payload)


@app.post("/api/auth/passkeys/register/verify")
def passkey_registration_verify():
    user_id = reporter_id()
    challenge = consume_passkey_challenge("passkey_registration_challenge")
    body = request.get_json(silent=True)
    credential = body.get("credential") if isinstance(body, dict) else None
    if user_id is None:
        return jsonify({"error": "Your sign-in expired. Sign in again before adding a passkey."}), 401
    if not challenge or not isinstance(credential, dict):
        return jsonify({"error": "The passkey request expired. Please try again."}), 400
    try:
        verification = verify_registration_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_origin=webauthn_origin(),
            expected_rp_id=webauthn_rp_id(),
            require_user_verification=True,
        )
    except Exception:
        return jsonify({"error": "The passkey could not be verified. Please try again on this site."}), 400
    response = credential.get("response") or {}
    credential_id = base64url_encode(verification.credential_id)
    public_key = base64url_encode(verification.credential_public_key)
    try:
        with db() as conn:
            conn.execute(
                """INSERT INTO passkeys(user_id,credential_id,public_key,sign_count,transports,
                   device_type,backed_up,created_at) VALUES (?,?,?,?,?,?,?,?)""",
                (user_id, credential_id, public_key, verification.sign_count,
                 json.dumps(response.get("transports") or []),
                 str(verification.credential_device_type),
                 int(verification.credential_backed_up), iso()),
            )
    except sqlite3.IntegrityError:
        return jsonify({"error": "This passkey is already linked to an account."}), 409
    return jsonify({"message": "Passkey added. You can use it the next time you sign in."}), 201


@app.post("/api/auth/passkeys/login/options")
def passkey_login_options():
    with db() as conn:
        count = conn.execute("SELECT COUNT(*) FROM passkeys").fetchone()[0]
    if not count:
        return jsonify({"error": "No passkey is set up yet. Sign in with email and password, then add one from My Reports."}), 404
    options = generate_authentication_options(
        rp_id=webauthn_rp_id(),
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    payload = webauthn_options_payload(options)
    store_passkey_challenge("passkey_login_challenge", payload["challenge"])
    return jsonify(payload)


@app.post("/api/auth/passkeys/login/verify")
def passkey_login_verify():
    challenge = consume_passkey_challenge("passkey_login_challenge")
    credential = request.get_json(silent=True) or {}
    if not challenge or not isinstance(credential, dict) or not isinstance(credential.get("id"), str):
        return jsonify({"error": "The passkey request expired. Please try again."}), 400
    with db() as conn:
        saved = conn.execute(
            """SELECT p.credential_id,p.public_key,p.sign_count,u.id AS user_id,u.email,
                      u.passkey_user_handle
               FROM passkeys p JOIN users u ON u.id=p.user_id WHERE p.credential_id=?""",
            (credential["id"],),
        ).fetchone()
    if not saved:
        return jsonify({"error": "That passkey is not linked to a Ripple account."}), 401
    user_handle = (credential.get("response") or {}).get("userHandle")
    if user_handle and user_handle != saved["passkey_user_handle"]:
        return jsonify({"error": "The passkey account did not match. Please try again."}), 401
    try:
        verification = verify_authentication_response(
            credential=credential,
            expected_challenge=base64url_to_bytes(challenge),
            expected_origin=webauthn_origin(),
            expected_rp_id=webauthn_rp_id(),
            credential_public_key=base64url_to_bytes(saved["public_key"]),
            credential_current_sign_count=saved["sign_count"],
            require_user_verification=True,
        )
    except Exception:
        return jsonify({"error": "Passkey sign-in could not be verified. Try again or use your email and password."}), 401
    with db() as conn:
        conn.execute("UPDATE passkeys SET sign_count=?,last_used_at=? WHERE credential_id=?",
                     (verification.new_sign_count, iso(), saved["credential_id"]))
    session.clear()
    session["reporter_id"] = saved["user_id"]
    session["reporter_email"] = saved["email"]
    return jsonify({"message": "Signed in with your passkey.", "authenticated": True, "email": saved["email"]})


@app.post("/api/auth/logout")
def logout_reporter():
    session.pop("reporter_id", None)
    session.pop("reporter_email", None)
    return jsonify({"message": "Signed out."})


@app.post("/api/reports")
def submit_report():
    user_id = reporter_id()
    if user_id is None:
        return jsonify({"error": "Sign in or create an account before submitting a report."}), 401
    body = request.form if request.form else (request.get_json(silent=True) or {})
    required = ["title", "category", "description", "location", "latitude", "longitude", "occurred_at", "severity"]
    missing = [field for field in required if not str(body.get(field, "")).strip()]
    if missing:
        return jsonify({"error": "Complete all required fields.", "fields": missing}), 400
    title = str(body["title"]).strip()[:120]
    category = str(body["category"]).strip()
    description = str(body["description"]).strip()[:2000]
    location = str(body["location"]).strip()[:160]
    if category not in ALLOWED_CATEGORIES:
        return jsonify({"error": "Choose a listed incident category."}), 400
    try:
        lat, lon, severity = float(body["latitude"]), float(body["longitude"]), int(body["severity"])
        happened = datetime.fromisoformat(str(body["occurred_at"]).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return jsonify({"error": "Check the coordinates, date and severity."}), 400
    if not (-90 <= lat <= 90 and -180 <= lon <= 180) or severity not in SEVERITY_LABELS:
        return jsonify({"error": "Coordinates or severity are outside the allowed range."}), 400
    if happened.tzinfo is None:
        happened = happened.replace(tzinfo=ZoneInfo("Asia/Kolkata"))
    if happened > utc_now() + timedelta(minutes=5) or happened < utc_now() - timedelta(days=365):
        return jsonify({"error": "Choose a date within the past year and not in the future."}), 400
    photo_name = None
    file = request.files.get("photo") if request.files else None
    if file and file.filename:
        filename = secure_filename(file.filename)
        header = file.stream.read(12)
        file.stream.seek(0)
        valid = (header.startswith(b"\xff\xd8\xff") or header.startswith(b"\x89PNG\r\n\x1a\n") or
                 (header.startswith(b"RIFF") and header[8:12] == b"WEBP"))
        if not valid:
            return jsonify({"error": "Upload a valid JPEG, PNG or WebP image (up to 5 MB)."}), 400
        photo_name = f"{uuid.uuid4().hex}_{filename}"
        file.save(UPLOAD_DIR / photo_name)
    report_id = f"RPL-{utc_now():%y%m%d}-{secrets.token_hex(3).upper()}"
    with db() as conn:
        conn.execute("""INSERT INTO incidents
            (report_id,title,category,description,location,latitude,longitude,photo_name,occurred_at,severity,status,verified,is_demo,reporter_id,created_at)
            VALUES (?,?,?,?,?,?,?,?,?,?, 'Submitted',0,0,?,?)""",
            (report_id,title,category,description,location,lat,lon,photo_name,iso(happened),severity,user_id,iso()))
    return jsonify({"message": "Your report has been recorded.", "report_id": report_id}), 201


@app.get("/api/track/<report_id>")
def track_report(report_id: str):
    with db() as conn:
        row = conn.execute("SELECT report_id,title,category,location,occurred_at,severity,status,verified,created_at,resolved_at,resolution_notes,is_demo FROM incidents WHERE report_id=?", (report_id.upper(),)).fetchone()
    if not row:
        return jsonify({"error": "No report matches that ID. Check the code and try again."}), 404
    result = dict(row)
    result["verified"] = bool(result["verified"])
    result["is_demo"] = bool(result["is_demo"])
    return jsonify(result)


@app.post("/api/admin/login")
def admin_login():
    body = request.get_json(silent=True) or {}
    password = str(body.get("password", ""))
    import hmac
    if not hmac.compare_digest(password, ADMIN_PASSWORD):
        return jsonify({"error": "That password did not match."}), 401
    session["admin_user"] = "Ripple administrator"
    return jsonify({"message": "Signed in", "user": session["admin_user"]})


@app.post("/api/admin/logout")
def admin_logout():
    if not admin_required():
        return jsonify({"error": "Sign in required."}), 401
    session.pop("admin_user", None)
    return jsonify({"message": "Signed out"})


@app.get("/api/admin/session")
def admin_session():
    return jsonify({"authenticated": admin_required(), "user": session.get("admin_user")})


@app.patch("/api/admin/incidents/<int:incident_id>")
def update_incident(incident_id: int):
    if not admin_required():
        return jsonify({"error": "Sign in required."}), 401
    body = request.get_json(silent=True) or {}
    allowed = {"status", "verified", "resolution_notes"}
    if not set(body).issubset(allowed) or not body:
        return jsonify({"error": "Choose a valid incident update."}), 400
    with db() as conn:
        row = conn.execute("SELECT report_id FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if not row:
            return jsonify({"error": "Incident not found."}), 404
        fields, values = [], []
        if "status" in body:
            if body["status"] not in ALLOWED_STATUSES:
                return jsonify({"error": "Choose a valid status."}), 400
            fields.append("status=?"); values.append(body["status"])
            if body["status"] == "Verified":
                fields.append("verified=1")
            if body["status"] == "Resolved":
                fields.append("resolved_at=?"); values.append(iso())
        if "verified" in body:
            if not isinstance(body["verified"], bool):
                return jsonify({"error": "Verification must be true or false."}), 400
            fields.append("verified=?"); values.append(1 if body["verified"] else 0)
        if "resolution_notes" in body:
            fields.append("resolution_notes=?"); values.append(str(body["resolution_notes"])[:1000])
        values.append(incident_id)
        conn.execute(f"UPDATE incidents SET {', '.join(fields)} WHERE id=?", values)
        log_activity(conn, "Incident updated", row["report_id"], json.dumps(body))
    return jsonify({"message": "Incident updated."})


@app.get("/api/admin/activity")
def admin_activity():
    if not admin_required():
        return jsonify({"error": "Sign in required."}), 401
    with db() as conn:
        rows = conn.execute("SELECT * FROM activity_log ORDER BY created_at DESC LIMIT 40").fetchall()
    return jsonify([dict(row) for row in rows])


@app.post("/api/admin/hotspots/<hotspot_id>")
def review_hotspot(hotspot_id: str):
    if not admin_required():
        return jsonify({"error": "Sign in required."}), 401
    body = request.get_json(silent=True) or {}
    action = body.get("action")
    statuses = {"verify": "Verified", "dismiss": "Dismissed", "escalate": "Escalated"}
    if action not in statuses:
        return jsonify({"error": "Choose verify, dismiss or escalate."}), 400
    with db() as conn:
        report_ids = body.get("report_ids") or []
        if not isinstance(report_ids, list) or not 2 <= len(report_ids) <= 250:
            return jsonify({"error": "Refresh the hotspot list and choose a valid cluster."}), 400
        placeholders = ",".join("?" for _ in report_ids)
        selected_rows = conn.execute(f"SELECT * FROM incidents WHERE report_id IN ({placeholders})", report_ids).fetchall()
        hotspots = make_hotspots(selected_rows)
        hotspot = next((item for item in hotspots if item["id"] == hotspot_id), None)
        if not hotspot:
            return jsonify({"error": "This hotspot has changed. Refresh and try again."}), 404
        status = statuses[action]
        note = str(body.get("note", ""))[:500]
        conn.execute("INSERT INTO hotspot_reviews(hotspot_id,status,note,updated_at,updated_by) VALUES (?,?,?,?,?) ON CONFLICT(hotspot_id) DO UPDATE SET status=excluded.status,note=excluded.note,updated_at=excluded.updated_at,updated_by=excluded.updated_by",
                     (hotspot_id,status,note,iso(),session.get("admin_user", "admin")))
        if action == "verify":
            report_ids = [item["report_id"] for item in hotspot["reports"]]
            conn.executemany("UPDATE incidents SET verified=1,status=CASE WHEN status='Submitted' THEN 'Verified' ELSE status END WHERE report_id=?", [(rid,) for rid in report_ids])
        log_activity(conn, f"Hotspot {status.lower()}", hotspot_id, note or hotspot["name"])
    return jsonify({"message": f"Hotspot marked {status.lower()}."})


@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "That image is larger than 5 MB."}), 413


init_db()

if __name__ == "__main__":
    if not os.environ.get("RIPPLE_ADMIN_PASSWORD"):
        print(f"Ripple admin password for this run: {ADMIN_PASSWORD}")
    host = os.environ.get("RIPPLE_HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "5000"))
    app.run(host=host, port=port, debug=False)
