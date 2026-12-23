"""Copy a password, then remove it from the clipboard a little later."""

from __future__ import annotations

import threading

import pyperclip

CLEAR_AFTER_SECONDS = 30


def copy(text: str) -> bool:
    """Copy to the system clipboard. Returns False if this computer has none we can use."""
    try:
        pyperclip.copy(text)
    except pyperclip.PyperclipException:
        return False
    return True


def clear_if_still(text: str) -> None:
    """Empty the clipboard, unless the person has copied something else since."""
    try:
        if pyperclip.paste() == text:
            pyperclip.copy("")
    except pyperclip.PyperclipException:
        pass


_pending: threading.Timer | None = None


def copy_then_clear(text: str, seconds: float = CLEAR_AFTER_SECONDS) -> bool:
    """Copy now and clear in the background. Needs the program to keep running."""
    global _pending
    if not copy(text):
        return False
    if _pending:
        _pending.cancel()  # its password was just replaced by this one
    _pending = threading.Timer(seconds, clear_if_still, args=(text,))
    _pending.daemon = True
    _pending.start()
    return True


def clear_now() -> None:
    """Do a waiting clear immediately. Call this before the program stops."""
    if _pending and _pending.is_alive():
        _pending.cancel()
        clear_if_still(*_pending.args)
