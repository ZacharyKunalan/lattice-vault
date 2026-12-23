"""Starts the real Windows app from its shortcut and unlocks a vault by typing.

GitHub Actions runs this. It takes over the keyboard for a few seconds, so do not
type while it runs.
"""

import ctypes
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pyperclip
import win32com.client
import win32gui
import win32process
from PIL import ImageGrab

from latticevault import shortcuts
from latticevault.desktop import TITLE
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
    found = []
    win32gui.EnumWindows(
        lambda handle, _: (
            found.append(handle)
            if win32gui.GetWindowText(handle) == TITLE and win32gui.IsWindowVisible(handle)
            else None
        ),
        None,
    )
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
    keyboard.AppActivate(TITLE)
    time.sleep(1)
    keyboard.SendKeys(PASSWORD + "{ENTER}")
    time.sleep(6)
    ImageGrab.grab().save("app-unlocked.png")

    # "Add login" is reached with Tab. A saved entry proves the page really works.
    keyboard.SendKeys("{TAB 7}{ENTER}")
    time.sleep(1)
    keyboard.SendKeys("Typed site{TAB}typed-name{TAB}typed-secret{ENTER}")
    wait_for(lambda: len(Vault.unlock(path, PASSWORD).entries()) == 2, "the new login", 15)
    time.sleep(1)
    ImageGrab.grab().save("app-saved.png")

    # From "Add login": two logins in the list, Copy username, Show, Copy password.
    keyboard.SendKeys("{TAB 3}{ENTER}")
    wait_for(lambda: pyperclip.paste() == "typed-name", "the copied username", 10)
    keyboard.SendKeys("{TAB 2}{ENTER}")
    wait_for(lambda: pyperclip.paste() == "typed-secret", "the copied password", 10)

    os.startfile(desktop_link)
    time.sleep(6)
    assert len(windows()) == 1, "a second launch must reuse the first window"

    _, process = win32process.GetWindowThreadProcessId(window)
    consoles = subprocess.run(
        ["tasklist", "/v", "/fo", "csv", "/fi", f"PID eq {process}"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    assert "pythonw" in consoles, consoles  # the version of Python without a console

    ctypes.windll.user32.PostMessageW(window, 0x0010, 0, 0)  # WM_CLOSE
    wait_for(lambda: not windows(), "the window to close")
    wait_for(lambda: pyperclip.paste() == "", "closing to clear the clipboard", 10)
    print("The Windows app works.")


if __name__ == "__main__":
    main()
