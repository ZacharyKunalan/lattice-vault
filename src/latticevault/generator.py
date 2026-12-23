"""Strong random passwords."""

from __future__ import annotations

import secrets
import string

from latticevault.errors import VaultError

MIN_LENGTH = 8
MAX_LENGTH = 128
DEFAULT_LENGTH = 20
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"


def generate_password(length: int = DEFAULT_LENGTH, *, symbols: bool = True) -> str:
    """Make a password with at least one character of each kind.

    ``secrets`` is Python's generator for security use. ``random`` is predictable.
    """
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise VaultError(f"Password length must be between {MIN_LENGTH} and {MAX_LENGTH}.")
    groups = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if symbols:
        groups.append(SYMBOLS)
    alphabet = "".join(groups)
    while True:  # draw again until every kind is present, which keeps the result unbiased
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(char in group for char in password) for group in groups):
            return password
