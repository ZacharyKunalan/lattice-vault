"""Holds the unlocked vault in memory, and drops it after a period of inactivity.

The browser only gets a random token in its cookie. The vault, its keys and the
master password never go into the cookie or onto the disk.
"""

from __future__ import annotations

import hmac
import secrets
import threading
import time

from latticevault.vault import Vault


class VaultSession:
    """At most one browser session can have the vault unlocked."""

    def __init__(self, lock_after_seconds: float) -> None:
        self.lock_after_seconds = lock_after_seconds
        self._mutex = threading.Lock()
        self._vault: Vault | None = None
        self._token = ""
        self._last_active = 0.0
        self._timer: threading.Timer | None = None

    def open(self, vault: Vault) -> str:
        """Remember an unlocked vault and return the token that gives access to it."""
        with self._mutex:
            self._clear()
            self._vault = vault
            self._token = secrets.token_urlsafe(32)
            self._last_active = time.monotonic()
            self._schedule(self.lock_after_seconds)
            return self._token

    def get(self, token: str) -> Vault | None:
        """Return the vault for a valid token, and count this as activity."""
        with self._mutex:
            if self._vault is None or not hmac.compare_digest(self._token.encode(), token.encode()):
                return None
            if self._remaining() <= 0:
                self._clear()
                return None
            self._last_active = time.monotonic()
            return self._vault

    def lock(self) -> None:
        with self._mutex:
            self._clear()

    @property
    def is_unlocked(self) -> bool:
        with self._mutex:
            return self._vault is not None

    def _remaining(self) -> float:
        return self.lock_after_seconds - (time.monotonic() - self._last_active)

    def _clear(self) -> None:
        self._vault = None
        self._token = ""
        if self._timer:
            self._timer.cancel()
            self._timer = None

    def _schedule(self, delay: float) -> None:
        # A timer locks the vault even if the browser tab was closed and no
        # further request ever arrives.
        self._timer = threading.Timer(delay, self._on_timer)
        self._timer.daemon = True
        self._timer.start()

    def _on_timer(self) -> None:
        with self._mutex:
            if self._vault is None or threading.current_thread() is not self._timer:
                return
            remaining = self._remaining()
            if remaining <= 0:
                self._clear()
            else:
                self._schedule(remaining)
