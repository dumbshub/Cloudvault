import os
import sqlite3
import uuid
from pathlib import Path
from functools import wraps

from flask import Flask, render_template, request, redirect, url_for, session, flash, send_file, send_from_directory, abort, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "storage"
DB_PATH = BASE_DIR / "cloudvault.db"
MAX_UPLOAD_MB = 100
PREVIEW_MIME_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".gif": "image/gif",
    ".pdf": "application/pdf",
    ".txt": "text/plain; charset=utf-8",
    ".md": "text/plain; charset=utf-8",
    ".csv": "text/plain; charset=utf-8",
    ".json": "text/plain; charset=utf-8",
    ".log": "text/plain; charset=utf-8",
    ".py": "text/plain; charset=utf-8",
    ".c": "text/plain; charset=utf-8",
    ".cpp": "text/plain; charset=utf-8",
    ".sh": "text/plain; charset=utf-8",
}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("CLOUDVAULT_SECRET", "change-this-secret-before-deployment")
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024
DATA_DIR.mkdir(exist_ok=True)

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                stored_name TEXT NOT NULL,
                original_name TEXT NOT NULL,
                size INTEGER NOT NULL,
                uploaded_at TEXT DEFAULT CURRENT_TIMESTAMP,
                vault_id INTEGER,
                FOREIGN KEY(user_id) REFERENCES users(id),
                FOREIGN KEY(vault_id) REFERENCES vaults(id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vaults (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                owner_id INTEGER NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(owner_id) REFERENCES users(id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vault_members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vault_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                role TEXT NOT NULL DEFAULT 'editor',
                joined_at TEXT DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(vault_id, user_id),
                FOREIGN KEY(vault_id) REFERENCES vaults(id),
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS vault_invites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vault_id INTEGER NOT NULL,
                sender_id INTEGER NOT NULL,
                recipient_id INTEGER NOT NULL,
                role TEXT NOT NULL DEFAULT 'editor',
                status TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                responded_at TEXT,
                FOREIGN KEY(vault_id) REFERENCES vaults(id),
                FOREIGN KEY(sender_id) REFERENCES users(id),
                FOREIGN KEY(recipient_id) REFERENCES users(id)
            )
        """)
        conn.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS idx_vault_invites_pending_unique
            ON vault_invites (vault_id, recipient_id)
            WHERE status = 'pending'
        """)
        file_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(files)").fetchall()
        }
        if "vault_id" not in file_cols:
            conn.execute("ALTER TABLE files ADD COLUMN vault_id INTEGER REFERENCES vaults(id)")

def wants_json():
    accept = request.headers.get("Accept", "")
    return (
        request.is_json
        or "application/json" in accept
        or request.headers.get("X-Requested-With") == "XMLHttpRequest"
    )

def get_vault_access(conn, vault_id, user_id):
    vault = conn.execute(
        """
        SELECT v.*, u.username AS owner_username
        FROM vaults v
        JOIN users u ON u.id = v.owner_id
        WHERE v.id = ?
        """,
        (vault_id,)
    ).fetchone()
    if not vault:
        return None, None
    if vault["owner_id"] == user_id:
        return vault, "owner"
    member = conn.execute(
        "SELECT role FROM vault_members WHERE vault_id = ? AND user_id = ?",
        (vault_id, user_id)
    ).fetchone()
    if not member:
        return None, None
    return vault, member["role"]

def get_file_for_user(conn, file_id, user_id):
    row = conn.execute("SELECT * FROM files WHERE id = ?", (file_id,)).fetchone()
    if not row:
        return None, None, None
    if row["vault_id"] is None:
        if row["user_id"] != user_id:
            return None, None, None
        return row, DATA_DIR / str(user_id), "owner"
    vault, role = get_vault_access(conn, row["vault_id"], user_id)
    if not vault:
        return None, None, None
    return row, DATA_DIR / "vaults" / str(row["vault_id"]), role

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

@app.context_processor
def inject_user():
    return {"current_username": session.get("username")}

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return render_template("landing.html")

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if len(username) < 3 or len(username) > 32:
            flash("Username must be between 3 and 32 characters.", "error")
        elif len(password) < 8:
            flash("Use a password with at least 8 characters.", "error")
        else:
            try:
                with db() as conn:
                    cur = conn.execute(
                        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                        (username, generate_password_hash(password))
                    )
                    user_id = cur.lastrowid
                session.clear()
                session["user_id"] = user_id
                session["username"] = username
                (DATA_DIR / str(user_id)).mkdir(exist_ok=True)
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                flash("That username is already taken.", "error")
    return render_template("auth.html", mode="signup")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with db() as conn:
            user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))
        flash("Incorrect username or password.", "error")
    return render_template("auth.html", mode="login")

@app.route("/logout")
@login_required
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    user_id = session["user_id"]
    requested_vault_id = request.args.get("vault", type=int)
    active_view = "requests" if request.args.get("view") == "requests" else "files"

    with db() as conn:
        owned_vaults = conn.execute(
            """
            SELECT v.*,
                   (SELECT COUNT(*) FROM vault_members vm WHERE vm.vault_id = v.id) AS member_count,
                   'owner' AS role
            FROM vaults v
            WHERE v.owner_id = ?
            ORDER BY v.created_at DESC, v.id DESC
            """,
            (user_id,)
        ).fetchall()

        shared_vaults = conn.execute(
            """
            SELECT v.*, vm.role, u.username AS owner_username,
                   (SELECT COUNT(*) FROM vault_members vm2 WHERE vm2.vault_id = v.id) AS member_count
            FROM vault_members vm
            JOIN vaults v ON v.id = vm.vault_id
            JOIN users u ON u.id = v.owner_id
            WHERE vm.user_id = ?
            ORDER BY vm.joined_at DESC, v.id DESC
            """,
            (user_id,)
        ).fetchall()

        incoming_invites = conn.execute(
            """
            SELECT vi.id, vi.vault_id, vi.sender_id, vi.recipient_id, vi.role, vi.status, vi.created_at,
                   v.name AS vault_name, u.username AS sender_username
            FROM vault_invites vi
            JOIN vaults v ON v.id = vi.vault_id
            JOIN users u ON u.id = vi.sender_id
            WHERE vi.recipient_id = ? AND vi.status = 'pending'
            ORDER BY vi.created_at DESC, vi.id DESC
            """,
            (user_id,)
        ).fetchall()

        active_vault = None
        active_vault_role = "owner"
        vault_members_list = []
        sent_invites = []

        if requested_vault_id:
            active_vault, active_vault_role = get_vault_access(conn, requested_vault_id, user_id)
            if not active_vault:
                flash("You do not have access to that shared vault.", "error")
                return redirect(url_for("dashboard"))
            rows = conn.execute(
                """
                SELECT f.*, u.username AS uploader_username
                FROM files f
                JOIN users u ON u.id = f.user_id
                WHERE f.vault_id = ?
                ORDER BY f.uploaded_at DESC, f.id DESC
                """,
                (requested_vault_id,)
            ).fetchall()
            total = conn.execute(
                "SELECT COALESCE(SUM(size), 0) AS total FROM files WHERE vault_id = ?",
                (requested_vault_id,)
            ).fetchone()["total"]
            vault_members_list = conn.execute(
                """
                SELECT u.id, u.username, vm.role, vm.joined_at
                FROM vault_members vm
                JOIN users u ON u.id = vm.user_id
                WHERE vm.vault_id = ?
                ORDER BY vm.joined_at ASC
                """,
                (requested_vault_id,)
            ).fetchall()
            if active_vault_role == "owner":
                sent_invites = conn.execute(
                    """
                    SELECT vi.id, vi.vault_id, vi.recipient_id, vi.role, vi.status, vi.created_at, vi.responded_at,
                           u.username AS recipient_username
                    FROM vault_invites vi
                    JOIN users u ON u.id = vi.recipient_id
                    WHERE vi.vault_id = ?
                    ORDER BY CASE vi.status WHEN 'pending' THEN 0 WHEN 'accepted' THEN 1 ELSE 2 END, vi.created_at DESC, vi.id DESC
                    """,
                    (requested_vault_id,)
                ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM files WHERE user_id = ? AND vault_id IS NULL ORDER BY uploaded_at DESC, id DESC",
                (user_id,)
            ).fetchall()
            total = conn.execute(
                "SELECT COALESCE(SUM(size), 0) AS total FROM files WHERE user_id = ? AND vault_id IS NULL",
                (user_id,)
            ).fetchone()["total"]

    return render_template(
        "dashboard.html",
        files=rows,
        total=total,
        max_mb=MAX_UPLOAD_MB,
        owned_vaults=owned_vaults,
        shared_vaults=shared_vaults,
        incoming_invites=incoming_invites,
        pending_invites_count=len(incoming_invites),
        active_vault=active_vault,
        active_vault_role=active_vault_role,
        vault_members_list=vault_members_list,
        sent_invites=sent_invites,
        active_view=active_view,
    )

def _handle_upload(vault_id=None):
    target_redirect = url_for("dashboard", vault=vault_id) if vault_id else url_for("dashboard")
    if vault_id is not None:
        with db() as conn:
            vault, role = get_vault_access(conn, vault_id, session["user_id"])
        if not vault:
            abort(404)
        if role not in ("owner", "editor"):
            abort(403)
        target_dir = DATA_DIR / "vaults" / str(vault_id)
    else:
        target_dir = DATA_DIR / str(session["user_id"])

    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        flash("Choose a file before uploading.", "error")
        return redirect(target_redirect)
    original = secure_filename(uploaded.filename)
    if not original:
        flash("That filename is not supported.", "error")
        return redirect(target_redirect)
    stored = f"{uuid.uuid4().hex}_{original}"
    target_dir.mkdir(parents=True, exist_ok=True)
    destination = target_dir / stored
    uploaded.save(destination)
    with db() as conn:
        conn.execute(
            "INSERT INTO files (user_id, stored_name, original_name, size, vault_id) VALUES (?, ?, ?, ?, ?)",
            (session["user_id"], stored, original, destination.stat().st_size, vault_id)
        )
    flash("File uploaded successfully.", "success")
    return redirect(target_redirect)

@app.route("/upload", methods=["POST"])
@login_required
def upload():
    vault_id = request.form.get("vault_id", type=int)
    return _handle_upload(vault_id=vault_id)

@app.route("/vaults/<int:vault_id>/upload", methods=["POST"])
@login_required
def upload_to_vault(vault_id):
    return _handle_upload(vault_id=vault_id)

@app.route("/vaults", methods=["POST"])
@login_required
def create_vault():
    payload = request.get_json(silent=True) if request.is_json else request.form
    name = (payload.get("name") or "").strip()
    if len(name) < 2 or len(name) > 50:
        msg = "Vault name must be between 2 and 50 characters."
        if wants_json():
            return jsonify({"ok": False, "error": msg}), 400
        flash(msg, "error")
        return redirect(url_for("dashboard"))

    with db() as conn:
        cur = conn.execute(
            "INSERT INTO vaults (name, owner_id) VALUES (?, ?)",
            (name, session["user_id"])
        )
        vault_id = cur.lastrowid
    (DATA_DIR / "vaults" / str(vault_id)).mkdir(parents=True, exist_ok=True)
    if wants_json():
        return jsonify({"ok": True, "vault_id": vault_id, "name": name}), 201
    flash(f'Shared vault "{name}" created.', "success")
    return redirect(url_for("dashboard", vault=vault_id))

@app.route("/vaults/<int:vault_id>/invites", methods=["POST"])
@login_required
def send_vault_invite(vault_id):
    payload = request.get_json(silent=True) if request.is_json else request.form
    raw_username = (payload.get("username") or "").strip().lstrip("@").strip()
    role = (payload.get("role") or "editor").strip().lower()

    def fail(message, status_code):
        if wants_json():
            return jsonify({"ok": False, "error": message}), status_code
        flash(message, "error")
        return redirect(url_for("dashboard", vault=vault_id))

    if role not in ("editor", "viewer"):
        return fail("Role must be Editor or Viewer.", 400)

    if not raw_username:
        return fail("Enter a username to invite.", 400)

    with db() as conn:
        vault = conn.execute("SELECT * FROM vaults WHERE id = ?", (vault_id,)).fetchone()
        if not vault:
            abort(404)
        if vault["owner_id"] != session["user_id"]:
            if wants_json():
                return jsonify({"ok": False, "error": "Only the vault owner can send invites."}), 403
            abort(403)

        recipient = conn.execute(
            "SELECT id, username FROM users WHERE LOWER(username) = LOWER(?)",
            (raw_username,)
        ).fetchone()
        if not recipient:
            return fail(f'No user found matching "@{raw_username}".', 404)

        if recipient["id"] == session["user_id"]:
            return fail("You cannot invite yourself to your own vault.", 400)

        already_member = conn.execute(
            "SELECT 1 FROM vault_members WHERE vault_id = ? AND user_id = ?",
            (vault_id, recipient["id"])
        ).fetchone()
        if already_member:
            return fail(f'@{recipient["username"]} is already a member of this vault.', 409)

        already_pending = conn.execute(
            "SELECT 1 FROM vault_invites WHERE vault_id = ? AND recipient_id = ? AND status = 'pending'",
            (vault_id, recipient["id"])
        ).fetchone()
        if already_pending:
            return fail(f'An invite is already pending for @{recipient["username"]}.', 409)

        try:
            cur = conn.execute(
                """
                INSERT INTO vault_invites (vault_id, sender_id, recipient_id, role, status)
                VALUES (?, ?, ?, ?, 'pending')
                """,
                (vault_id, session["user_id"], recipient["id"], role)
            )
            invite_row = conn.execute(
                """
                SELECT vi.id, vi.vault_id, vi.sender_id, vi.recipient_id, vi.role, vi.status, vi.created_at,
                       u.username AS recipient_username
                FROM vault_invites vi
                JOIN users u ON u.id = vi.recipient_id
                WHERE vi.id = ?
                """,
                (cur.lastrowid,)
            ).fetchone()
        except sqlite3.IntegrityError:
            return fail(f'An invite is already pending for @{recipient["username"]}.', 409)

    msg = f'Invite request sent to @{recipient["username"]}.'
    if wants_json():
        return jsonify({
            "ok": True,
            "message": msg,
            "invite": dict(invite_row),
        }), 201
    flash(msg, "success")
    return redirect(url_for("dashboard", vault=vault_id))

@app.route("/invites", methods=["GET"])
@login_required
def list_invites():
    user_id = session["user_id"]
    with db() as conn:
        incoming = conn.execute(
            """
            SELECT vi.id, vi.vault_id, vi.sender_id, vi.recipient_id, vi.role, vi.status, vi.created_at,
                   v.name AS vault_name, u.username AS sender_username
            FROM vault_invites vi
            JOIN vaults v ON v.id = vi.vault_id
            JOIN users u ON u.id = vi.sender_id
            WHERE vi.recipient_id = ? AND vi.status = 'pending'
            ORDER BY vi.created_at DESC, vi.id DESC
            """,
            (user_id,)
        ).fetchall()

        outgoing = conn.execute(
            """
            SELECT vi.id, vi.vault_id, vi.recipient_id, vi.role, vi.status, vi.created_at, vi.responded_at,
                   v.name AS vault_name, u.username AS recipient_username
            FROM vault_invites vi
            JOIN vaults v ON v.id = vi.vault_id
            JOIN users u ON u.id = vi.recipient_id
            WHERE v.owner_id = ?
            ORDER BY vi.created_at DESC, vi.id DESC
            """,
            (user_id,)
        ).fetchall()

    if wants_json() or request.args.get("format") == "json":
        return jsonify({
            "incoming": [dict(r) for r in incoming],
            "outgoing": [dict(r) for r in outgoing],
        })
    return redirect(url_for("dashboard", view="requests"))

@app.route("/invites/<int:invite_id>/accept", methods=["POST"])
@login_required
def accept_invite(invite_id):
    user_id = session["user_id"]
    with db() as conn:
        invite = conn.execute(
            """
            SELECT vi.*, v.name AS vault_name
            FROM vault_invites vi
            JOIN vaults v ON v.id = vi.vault_id
            WHERE vi.id = ?
            """,
            (invite_id,)
        ).fetchone()
        if not invite:
            abort(404)
        if invite["recipient_id"] != user_id:
            if wants_json():
                return jsonify({"ok": False, "error": "You are not authorized to respond to this invite."}), 403
            abort(403)
        if invite["status"] != "pending":
            msg = "This invite has already been handled."
            if wants_json():
                return jsonify({"ok": False, "error": msg}), 400
            flash(msg, "error")
            return redirect(url_for("dashboard", view="requests"))

        conn.execute(
            "INSERT OR IGNORE INTO vault_members (vault_id, user_id, role) VALUES (?, ?, ?)",
            (invite["vault_id"], user_id, invite["role"])
        )
        conn.execute(
            "UPDATE vault_invites SET status = 'accepted', responded_at = CURRENT_TIMESTAMP WHERE id = ?",
            (invite_id,)
        )

    msg = f'Joined shared vault "{invite["vault_name"]}".'
    if wants_json():
        return jsonify({
            "ok": True,
            "message": msg,
            "vault_id": invite["vault_id"],
            "vault_name": invite["vault_name"],
        })
    flash(msg, "success")
    return redirect(url_for("dashboard", vault=invite["vault_id"]))

@app.route("/invites/<int:invite_id>/decline", methods=["POST"])
@login_required
def decline_invite(invite_id):
    user_id = session["user_id"]
    with db() as conn:
        invite = conn.execute("SELECT * FROM vault_invites WHERE id = ?", (invite_id,)).fetchone()
        if not invite:
            abort(404)
        if invite["recipient_id"] != user_id:
            if wants_json():
                return jsonify({"ok": False, "error": "You are not authorized to respond to this invite."}), 403
            abort(403)
        if invite["status"] != "pending":
            msg = "This invite has already been handled."
            if wants_json():
                return jsonify({"ok": False, "error": msg}), 400
            flash(msg, "error")
            return redirect(url_for("dashboard", view="requests"))

        conn.execute(
            "UPDATE vault_invites SET status = 'declined', responded_at = CURRENT_TIMESTAMP WHERE id = ?",
            (invite_id,)
        )

    msg = "Invite request declined."
    if wants_json():
        return jsonify({"ok": True, "message": msg})
    flash(msg, "success")
    return redirect(url_for("dashboard", view="requests"))

@app.route("/download/<int:file_id>")
@login_required
def download(file_id):
    with db() as conn:
        row, storage_dir, _role = get_file_for_user(conn, file_id, session["user_id"])
    if not row:
        abort(404)
    path = storage_dir / row["stored_name"]
    if not path.is_file():
        abort(404)
    return send_file(path, as_attachment=True, download_name=row["original_name"])

@app.route("/preview/<int:file_id>")
@login_required
def preview(file_id):
    with db() as conn:
        row, storage_dir, _role = get_file_for_user(conn, file_id, session["user_id"])
    if not row:
        abort(404)
    ext = Path(row["original_name"]).suffix.lower()
    mimetype = PREVIEW_MIME_TYPES.get(ext)
    if not mimetype:
        abort(415)
    path = storage_dir / row["stored_name"]
    if not path.is_file():
        abort(404)
    response = send_from_directory(
        storage_dir,
        row["stored_name"],
        mimetype=mimetype,
        as_attachment=False,
        download_name=row["original_name"],
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response

@app.route("/delete/<int:file_id>", methods=["POST"])
@login_required
def delete(file_id):
    with db() as conn:
        row, storage_dir, role = get_file_for_user(conn, file_id, session["user_id"])
        if not row:
            abort(404)
        if role not in ("owner", "editor"):
            abort(403)
        path = storage_dir / row["stored_name"]
        if path.is_file():
            path.unlink()
        conn.execute("DELETE FROM files WHERE id = ?", (file_id,))
        vault_id = row["vault_id"]
    flash("File deleted.", "success")
    return redirect(url_for("dashboard", vault=vault_id) if vault_id else url_for("dashboard"))

@app.errorhandler(413)
def too_large(_error):
    flash(f"File is too large. Maximum upload size is {MAX_UPLOAD_MB} MB.", "error")
    return redirect(url_for("dashboard"))

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
