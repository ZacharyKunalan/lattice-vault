"""The local web interface."""

from __future__ import annotations

import threading
import webbrowser
from pathlib import Path

import click
import waitress

from latticevault import clipboard
from latticevault.web.app import create_app

# Fixed on purpose. This address means "this computer only", so other devices on
# the same Wi-Fi cannot connect. There is no option to change it.
HOST = "127.0.0.1"


def serve(path: Path, *, port: int, lock_after_seconds: float, open_browser: bool) -> None:
    app = create_app(path, lock_after_seconds=lock_after_seconds)
    url = f"http://{HOST}:{port}"
    try:
        server = waitress.create_server(app, host=HOST, port=port)
    except OSError as exc:
        raise click.ClickException(
            f"Port {port} is already in use. Try: vault web --port {port + 1}"
        ) from exc
    click.echo(f"Lattice Vault is running at {url}\nPress Ctrl+C here to stop it.")
    if open_browser:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        server.run()
    finally:
        app.extensions["vault_session"].lock()
        clipboard.clear_now()
