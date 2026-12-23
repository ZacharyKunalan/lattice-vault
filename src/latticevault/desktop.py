"""Lattice Vault as a normal Windows app, with its own window and taskbar icon.

The window is Microsoft Edge, which is part of Windows, in "app mode": no tabs,
no address bar and none of the person's extensions. It shows the same local web
interface as ``vault web``.

Everything started here is signed by its publisher (Edge by Microsoft, Python by
the Python Software Foundation). That matters because Windows Smart App Control
refuses to run unsigned programs that it does not know.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

import waitress

from latticevault import clipboard
from latticevault.cli import DEFAULT_PATH
from latticevault.errors import VaultError
from latticevault.web import HOST
from latticevault.web.app import create_app

TITLE = "Lattice Vault"
ICON = Path(__file__).parent / "web" / "static" / "app.ico"

# Windows groups taskbar buttons by this name. The shortcuts carry the same one,
# so the taskbar shows our icon instead of Edge's and can pin the app.
APP_ID = "LatticeVault.Desktop"

# A note attached to our window, so that a second launch can find it.
WINDOW_MARK = "LatticeVaultWindow"


def launch_command() -> tuple[Path, str]:
    """The program and arguments that shortcuts use to start the app.

    pythonw.exe is Python without a console, and it is signed. pip can also
    create a "lattice-vault.exe", but that file is unsigned and different on each
    computer, so Smart App Control blocks it.
    """
    return Path(sys.executable).with_name("pythonw.exe"), "-m latticevault.desktop"


def main() -> None:
    """Open the app window and stay running until it is closed."""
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


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    user32.GetPropW.argtypes = [wintypes.HWND, wintypes.LPCWSTR]
    user32.GetPropW.restype = wintypes.HANDLE
    user32.SetPropW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.HANDLE]
    user32.IsWindow.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, wintypes.LPDWORD]
    _EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    def _run(path: Path) -> None:
        # Windows removes this marker when the app ends. If it is already there, a
        # window is open, so bring that one forward instead of opening a second.
        _marker = kernel32.CreateMutexW(None, False, APP_ID)
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            _show_existing_window()
            return

        edge = _find_edge()
        app = create_app(path, desktop=True)
        # Port 0 asks Windows for any free port.
        server = waitress.create_server(app, host=HOST, port=0)
        threading.Thread(target=server.run, daemon=True).start()
        browser = _open_edge(edge, f"http://{HOST}:{server.effective_port}")
        try:
            window = _wait_for_window(browser)
            _take_over_taskbar_button(window)
            while user32.IsWindow(window):
                time.sleep(0.3)
        finally:
            app.extensions["vault_session"].lock()
            clipboard.clear_now()
            browser.terminate()  # Edge likes to keep running without a window

    def _find_edge() -> Path:
        for variable in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
            folder = os.environ.get(variable)
            if folder:
                edge = Path(folder) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
                if edge.exists():
                    return edge
        raise VaultError("Microsoft Edge was not found. Use this instead: vault web")

    def _open_edge(edge: Path, url: str) -> subprocess.Popen[bytes]:
        # A profile of its own keeps this apart from the person's normal Edge.
        # InPrivate means no history, no cookies on disk and no offer to save the
        # master password.
        profile = Path(os.environ["LOCALAPPDATA"]) / "LatticeVault" / "window"
        return subprocess.Popen(  # noqa: S603 - fixed program, no user input
            [
                str(edge),
                f"--app={url}",
                f"--user-data-dir={profile}",
                "--inprivate",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-extensions",
                "--disable-sync",
                "--window-size=1180,780",
            ]
        )

    def _find_window(matches: Callable[[int], bool]) -> int | None:
        found: list[int] = []

        def visit(handle: int, _: int) -> bool:
            if user32.IsWindowVisible(handle) and matches(handle):
                found.append(handle)
            return True

        user32.EnumWindows(_EnumProc(visit), 0)
        return found[0] if found else None

    def _wait_for_window(browser: subprocess.Popen[bytes]) -> int:
        def belongs_to_browser(handle: int) -> bool:
            process = wintypes.DWORD()
            user32.GetWindowThreadProcessId(handle, ctypes.byref(process))
            return process.value == browser.pid

        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            window = _find_window(belongs_to_browser)
            if window:
                return window
            time.sleep(0.05)
        raise VaultError("The window did not open. Try again, or use: vault web")

    def _show_existing_window() -> None:
        window = _find_window(lambda handle: bool(user32.GetPropW(handle, WINDOW_MARK)))
        if window:
            user32.ShowWindow(window, 9)  # SW_RESTORE
            user32.SetForegroundWindow(window)

    def _take_over_taskbar_button(window: int) -> None:
        """Make the taskbar treat Edge's window as Lattice Vault."""
        import pythoncom
        from win32com.propsys import propsys, pscon

        user32.SetPropW(window, WINDOW_MARK, 1)
        program, arguments = launch_command()
        store = propsys.SHGetPropertyStoreForWindow(window, propsys.IID_IPropertyStore)
        for key, value in (
            (pscon.PKEY_AppUserModel_RelaunchCommand, f'"{program}" {arguments}'),
            (pscon.PKEY_AppUserModel_RelaunchDisplayNameResource, TITLE),
            (pscon.PKEY_AppUserModel_RelaunchIconResource, f"{ICON},0"),
            (pscon.PKEY_AppUserModel_ID, APP_ID),  # last, because it applies the others
        ):
            store.SetValue(key, propsys.PROPVARIANTType(value, pythoncom.VT_LPWSTR))
        store.Commit()


if __name__ == "__main__":
    main()
