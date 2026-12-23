"""Lattice Vault as a normal Windows app, with its own window and taskbar icon.

This shows the same local web interface inside a window drawn by WebView2, the
browser engine that comes with Windows. The window keeps no history or cookies
on disk, and has none of the extensions installed in the person's browser.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

import waitress

from latticevault import clipboard
from latticevault.cli import DEFAULT_PATH
from latticevault.web import HOST
from latticevault.web.app import create_app

TITLE = "Lattice Vault"
ICON = Path(__file__).parent / "assets" / "app.ico"

# Windows groups taskbar buttons by this name. The shortcuts carry the same one,
# so the taskbar shows our icon instead of Python's and can pin the app.
APP_ID = "LatticeVault.Desktop"


def main() -> None:
    """Open the app window. This is what the ``lattice-vault`` command runs."""
    if sys.platform != "win32":
        raise SystemExit("The app window is only available on Windows. Use: vault web")
    try:
        _run(Path(os.environ.get("LATTICE_VAULT", DEFAULT_PATH)))
    except Exception as exc:  # there is no console, so an error would be invisible
        import ctypes

        ctypes.windll.user32.MessageBoxW(
            None, f"Lattice Vault could not start.\n\n{exc}", TITLE, 16
        )
        raise


def _run(path: Path) -> None:
    if sys.platform != "win32":
        return
    import ctypes

    import webview

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    # Windows removes this marker when the app ends. If it is already there, a
    # window is open, so bring that one forward instead of opening a second.
    marker = kernel32.CreateMutexW(None, False, APP_ID)
    if marker and ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        _show_existing_window()
        return

    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_ID)
    app = create_app(path)
    # Port 0 asks Windows for any free port.
    server = waitress.create_server(app, host=HOST, port=0)
    threading.Thread(target=server.run, daemon=True).start()
    window = webview.create_window(
        TITLE,
        f"http://{HOST}:{server.effective_port}",
        width=1180,
        height=780,
        min_size=(420, 560),
        background_color="#12161c",
        text_select=True,
    )

    def dark_title_bar() -> None:
        on = ctypes.c_int(1)
        handle = ctypes.c_void_p(window.native.Handle.ToInt64())
        # 20 is DWMWA_USE_IMMERSIVE_DARK_MODE
        ctypes.windll.dwmapi.DwmSetWindowAttribute(handle, 20, ctypes.byref(on), 4)

    window.events.before_show += dark_title_bar
    try:
        webview.start(gui="edgechromium", icon=str(ICON), private_mode=True)
    finally:
        app.extensions["vault_session"].lock()
        clipboard.clear_now()


def _show_existing_window() -> None:
    if sys.platform != "win32":
        return
    import ctypes

    user32 = ctypes.WinDLL("user32")
    user32.FindWindowW.restype = ctypes.c_void_p
    window = ctypes.c_void_p(user32.FindWindowW(None, TITLE))
    if window:
        user32.ShowWindow(window, 9)  # SW_RESTORE
        user32.SetForegroundWindow(window)
