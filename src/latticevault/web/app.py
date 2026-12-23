"""Flask routes. Each one checks its input, calls the engine and returns the result.

Passwords are never in a URL and never in the entry list. The browser only
receives one when the person clicks "Show", or "Copy" where the server has no
clipboard to use.
"""

from __future__ import annotations

import secrets
import threading
import webbrowser
from collections.abc import Callable
from functools import wraps
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask.typing import ResponseReturnValue
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import HTTPException

from latticevault import clipboard, sharing
from latticevault.entries import Entry
from latticevault.errors import UnlockError, VaultConflictError, VaultError
from latticevault.generator import DEFAULT_LENGTH, generate_password
from latticevault.vault import MAX_FILE_SIZE, MIN_MASTER_PASSWORD_LENGTH, Vault, backup_name
from latticevault.web.session import VaultSession

LOCAL_NAMES = ("127.0.0.1", "localhost")

CONTENT_SECURITY_POLICY = "; ".join(
    [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self'",
        "connect-src 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
    ]
)

View = Callable[..., ResponseReturnValue]


def _public_view(entry: Entry) -> dict[str, str]:
    """An entry without its password."""
    data = entry.to_dict()
    del data["password"]
    return data


def create_app(path: Path, *, lock_after_seconds: float = 300, desktop: bool = False) -> Flask:
    app = Flask(__name__)
    app.config.update(
        # New for every run, so cookies from an earlier run stop working.
        SECRET_KEY=secrets.token_bytes(32),
        SESSION_COOKIE_NAME="lattice_vault",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        WTF_CSRF_TIME_LIMIT=None,  # tokens end with the session instead
        MAX_CONTENT_LENGTH=512 * 1024,
    )
    vault_session = VaultSession(lock_after_seconds)
    app.extensions["vault_session"] = vault_session
    # The server handles requests in parallel. The vault must change one at a time.
    vault_mutex = threading.Lock()

    # ------------------------------------------------------ rules for every page

    @app.before_request
    def only_local_names() -> ResponseReturnValue | None:
        # Stops "DNS rebinding", where a hostile website points its own domain
        # name at 127.0.0.1 to get the browser to talk to this app.
        if request.host.rsplit(":", 1)[0] not in LOCAL_NAMES:
            return Response("Not allowed", status=403)
        if request.endpoint == "restore":  # the only upload that may be large
            request.max_content_length = MAX_FILE_SIZE + 64 * 1024
        return None

    CSRFProtect(app)  # its check runs after the one above

    @app.after_request
    def security_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = CONTENT_SECURITY_POLICY
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
        response.headers["Permissions-Policy"] = "camera=(), geolocation=(), microphone=(), usb=()"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(CSRFError)
    def csrf_failed(_: CSRFError) -> ResponseReturnValue:
        if request.path.startswith("/api/"):
            return jsonify(error="Your session ended. Unlock the vault again."), 401
        flash("That page was out of date. Please try again.")
        return redirect(url_for("login"))

    @app.errorhandler(HTTPException)
    def plain_error(error: HTTPException) -> ResponseReturnValue:
        if error.code == 413 and not request.path.startswith("/api/"):
            flash("That is too large to be a vault file.")
            return redirect(url_for("login"))
        return jsonify(error=error.name), error.code or 500

    @app.errorhandler(VaultError)
    def expected_problem(error: VaultError) -> ResponseReturnValue:
        return jsonify(error=str(error)), 409 if isinstance(error, VaultConflictError) else 400

    def current_vault() -> Vault | None:
        return vault_session.get(session.get("token", ""))

    def api(view: View) -> View:
        """Require an unlocked vault, and run one request at a time."""

        @wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> ResponseReturnValue:
            vault = current_vault()
            if vault is None:
                return jsonify(error="The vault is locked."), 401
            with vault_mutex:
                g.vault = vault
                return view(*args, **kwargs)

        return wrapper

    def body() -> dict[str, Any]:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise VaultError("The request was not understood.")
        return data

    def text(data: dict[str, Any], name: str) -> str:
        value = data.get(name)
        if not isinstance(value, str):
            raise VaultError(f"{name} is missing.")
        return value

    # --------------------------------------------------------------------- pages

    @app.get("/")
    def dashboard() -> ResponseReturnValue:
        if current_vault() is None:
            return redirect(url_for("login"))
        return render_template(
            "dashboard.html",
            lock_after=int(lock_after_seconds),
            clear_after=clipboard.CLEAR_AFTER_SECONDS,
            min_length=MIN_MASTER_PASSWORD_LENGTH,
            desktop=desktop,
            backup_name=backup_name(),
        )

    @app.get("/login")
    def login() -> ResponseReturnValue:
        if current_vault() is not None:
            return redirect(url_for("dashboard"))
        return render_template(
            "login.html", is_new=not path.exists(), min_length=MIN_MASTER_PASSWORD_LENGTH
        )

    @app.post("/login")
    def unlock() -> ResponseReturnValue:
        password = request.form.get("password", "")
        try:
            # The lock also means password guesses cannot run side by side.
            with vault_mutex:
                if path.exists():
                    vault = Vault.unlock(path, password)
                elif password != request.form.get("confirm"):
                    raise VaultError("The two passwords are not the same.")
                else:
                    vault = Vault.create(path, password)
        except VaultError as exc:
            flash(
                "Wrong master password, or the vault file was changed."
                if isinstance(exc, UnlockError)
                else str(exc)
            )
            return redirect(url_for("login"))
        session.clear()
        session["token"] = vault_session.open(vault)
        return redirect(url_for("dashboard"))

    @app.post("/restore")
    def restore() -> ResponseReturnValue:
        """First run on a new computer: bring back a vault from a backup file."""
        upload = request.files.get("backup")
        try:
            if upload is None:
                raise VaultError("Choose a backup file first.")
            with vault_mutex:
                vault = Vault.restore(path, upload.read(), request.form.get("password", ""))
        except UnlockError:
            flash("Wrong master password for this backup, or the file is damaged.")
            return redirect(url_for("login"))
        except VaultError as exc:
            flash(str(exc))
            return redirect(url_for("login"))
        session.clear()
        session["token"] = vault_session.open(vault)
        return redirect(url_for("dashboard"))

    @app.post("/lock")
    def lock() -> ResponseReturnValue:
        if current_vault() is not None:
            vault_session.lock()
        session.clear()
        return redirect(url_for("login"))

    # ------------------------------------------------------------------- entries

    @app.post("/api/ping")
    @api
    def ping() -> ResponseReturnValue:
        """The page calls this while the person is active, to stay unlocked."""
        return jsonify(ok=True)

    @app.get("/api/entries")
    @api
    def list_entries() -> ResponseReturnValue:
        entries = [_public_view(entry) for entry in g.vault.entries()]
        return jsonify(entries=entries, folders=g.vault.folders())

    @app.post("/api/entries")
    @api
    def add_entry() -> ResponseReturnValue:
        return jsonify(entry=_public_view(g.vault.add(body()))), 201

    @app.put("/api/entries/<entry_id>")
    @api
    def edit_entry(entry_id: str) -> ResponseReturnValue:
        return jsonify(entry=_public_view(g.vault.update(entry_id, body())))

    @app.delete("/api/entries/<entry_id>")
    @api
    def delete_entry(entry_id: str) -> ResponseReturnValue:
        g.vault.delete(entry_id)
        return jsonify(ok=True)

    @app.post("/api/entries/<entry_id>/password")
    @api
    def reveal_password(entry_id: str) -> ResponseReturnValue:
        return jsonify(password=g.vault.get(entry_id).password)

    @app.post("/api/entries/<entry_id>/copy")
    @api
    def copy_password(entry_id: str) -> ResponseReturnValue:
        # A web page may only clear the clipboard while its tab is in front. This
        # program runs on the same computer, so it can do the job reliably.
        password = g.vault.get(entry_id).password
        if clipboard.copy_then_clear(password):
            return jsonify(copied=True)
        return jsonify(copied=False, password=password)

    @app.post("/api/entries/<entry_id>/open")
    @api
    def open_website(entry_id: str) -> ResponseReturnValue:
        """The app window uses this to open links in the person's normal browser."""
        url = g.vault.get(entry_id).url
        # Entries can come from other people. Only ever open real web addresses:
        # Windows would happily start a program for other kinds.
        if not desktop or not url.lower().startswith(("https://", "http://")):
            raise VaultError("That is not a web address.")
        webbrowser.open(url)
        return jsonify(ok=True)

    # Folder names go in the request body, because addresses can end up in logs.

    @app.post("/api/folders")
    @api
    def create_folder() -> ResponseReturnValue:
        return jsonify(folder=g.vault.create_folder(text(body(), "name"))), 201

    @app.put("/api/folders")
    @api
    def rename_folder() -> ResponseReturnValue:
        data = body()
        return jsonify(folder=g.vault.rename_folder(text(data, "name"), text(data, "new_name")))

    @app.delete("/api/folders")
    @api
    def delete_folder() -> ResponseReturnValue:
        g.vault.delete_folder(text(body(), "name"))
        return jsonify(ok=True)

    @app.post("/api/generate")
    @api
    def generate() -> ResponseReturnValue:
        data = body()
        length = data.get("length", DEFAULT_LENGTH)
        if type(length) is not int:
            raise VaultError("Password length must be a whole number.")
        return jsonify(password=generate_password(length, symbols=data.get("symbols") is not False))

    # ------------------------------------------------------------------- sharing

    @app.get("/api/address")
    @api
    def my_address() -> ResponseReturnValue:
        key = g.vault.identity.public
        return jsonify(address=sharing.address_of(key), fingerprint=sharing.fingerprint(key))

    @app.post("/api/address/check")
    @api
    def check_address() -> ResponseReturnValue:
        key = sharing.parse_address(text(body(), "address"))
        return jsonify(fingerprint=sharing.fingerprint(key))

    @app.post("/api/entries/<entry_id>/share")
    @api
    def share_entry(entry_id: str) -> ResponseReturnValue:
        recipient = sharing.parse_address(text(body(), "address"))
        return jsonify(shared=sharing.share_entry(g.vault.get(entry_id), recipient))

    @app.post("/api/receive")
    @api
    def receive() -> ResponseReturnValue:
        """Preview what was shared. Only saves it when asked to."""
        data = body()
        fields = sharing.open_share(text(data, "shared"), g.vault.identity)
        if data.get("save") is True:
            return jsonify(entry=_public_view(g.vault.add(fields))), 201
        return jsonify(site=fields["site"], username=fields.get("username", ""))

    # ------------------------------------------------------------------ settings

    @app.post("/api/backup")
    @api
    def backup() -> ResponseReturnValue:
        return Response(
            g.vault.backup(),
            mimetype="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{backup_name()}"'},
        )

    @app.post("/api/master-password")
    @api
    def change_master_password() -> ResponseReturnValue:
        data = body()
        g.vault.change_master_password(text(data, "current"), text(data, "new"))
        return jsonify(ok=True)

    return app
