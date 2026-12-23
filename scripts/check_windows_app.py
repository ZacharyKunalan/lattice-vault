"""Starts the real Windows app from its shortcut and unlocks a vault by typing.

GitHub Actions runs this. It takes over the keyboard for a few seconds, so do not
type while it runs.
"""

import os
import sys
import tempfile
import time
from pathlib import Path

import pyperclip
import win32com.client
import win32gui
from PIL import ImageGrab

from latticevault import shortcuts
from latticevault.desktop import WINDOW_MARK, user32
from latticevault.vault import Vault

PASSWORD = "demo password only"  # noqa: S105 - protects nothing but fake data


def wait_for(check, what, seconds=40):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if result := check():
            return result
        time.sleep(0.25)
    ImageGrab.grab().save("app-failed.png")
    sys.exit(f"Timed out waiting for {what}")


def windows():
    """Every visible window that the app has marked as its own."""
    found = []

    def visit(handle, _):
        if win32gui.IsWindowVisible(handle) and user32.GetPropW(handle, WINDOW_MARK):
            found.append(handle)

    win32gui.EnumWindows(visit, None)
    return found


def main():
    path = Path(tempfile.mkdtemp()) / "check.lvault"
    Vault.create(path, PASSWORD).add({"site": "Example", "password": "fake"})
    os.environ["LATTICE_VAULT"] = str(path)

    desktop_link = shortcuts.install()[0]
    os.startfile(desktop_link)  # the same as a double-click
    window = wait_for(windows, "the window")[0]
    time.sleep(6)
    ImageGrab.grab().save("app-login.png")

    keyboard = win32com.client.Dispatch("WScript.Shell")
    print("Window title:", win32gui.GetWindowText(window))
    win32gui.SetForegroundWindow(window)
    time.sleep(1)
    keyboard.SendKeys(PASSWORD + "{ENTER}")
    time.sleep(6)
    ImageGrab.grab().save("app-unlocked.png")

    # "Add login" is reached with Tab. A saved entry proves the page really works.
    keyboard.SendKeys("{TAB 8}{ENTER}")
    time.sleep(1)
    keyboard.SendKeys("Typed site{TAB}typed-name{TAB}typed-secret{ENTER}")
    wait_for(lambda: len(Vault.unlock(path, PASSWORD).entries()) == 2, "the new login", 15)
    time.sleep(1)
    ImageGrab.grab().save("app-saved.png")

    # From "Add login": New folder, two logins in the list, Copy username, Show, Copy password.
    keyboard.SendKeys("{TAB 4}{ENTER}")
    wait_for(lambda: pyperclip.paste() == "typed-name", "the copied username", 10)
    keyboard.SendKeys("{TAB 2}{ENTER}")
    wait_for(lambda: pyperclip.paste() == "typed-secret", "the copied password", 10)

    # Back up through the real Windows "Save as" window.
    # Edge refuses to save in system folders, such as the temporary one, so use Documents.
    copy = Path.home() / "Documents" / f"check-{os.getpid()}.lvault"
    keyboard.SendKeys("+{TAB}" * 10 + "{ENTER}")
    time.sleep(1)
    keyboard.SendKeys("{TAB}{ENTER}")
    time.sleep(4)
    ImageGrab.grab().save("app-backup.png")
    keyboard.SendKeys(str(copy) + "{ENTER}")
    wait_for(lambda: copy.exists() and copy.read_bytes() == path.read_bytes(), "the backup", 20)
    time.sleep(1)
    ImageGrab.grab().save("app-backup-done.png")

    os.startfile(desktop_link)
    time.sleep(6)
    assert len(windows()) == 1, "a second launch must reuse the first window"

    win32gui.PostMessage(window, 0x0010, 0, 0)  # WM_CLOSE
    wait_for(lambda: not windows(), "the window to close")
    wait_for(lambda: pyperclip.paste() == "", "closing to clear the clipboard", 10)

    # A new computer: no vault yet, so the first page offers to restore the backup.
    path = path.with_name("new-computer.lvault")
    os.environ["LATTICE_VAULT"] = str(path)
    os.startfile(desktop_link)
    window = wait_for(windows, "the window again")[0]
    time.sleep(6)
    win32gui.SetForegroundWindow(window)
    time.sleep(1)
    keyboard.SendKeys("{TAB 3}{ENTER}{TAB}{ENTER}")
    time.sleep(4)
    ImageGrab.grab().save("app-restore.png")
    keyboard.SendKeys(str(copy) + "{ENTER}")
    time.sleep(2)
    keyboard.SendKeys("{TAB}" + PASSWORD + "{ENTER}")
    wait_for(path.exists, "the restored vault", 15)
    time.sleep(4)
    ImageGrab.grab().save("app-restored.png")
    assert len(Vault.unlock(path, PASSWORD).entries()) == 2
    win32gui.PostMessage(window, 0x0010, 0, 0)
    wait_for(lambda: not windows(), "the window to close again")
    copy.unlink()
    print("The Windows app works.")


if __name__ == "__main__":
    main()
