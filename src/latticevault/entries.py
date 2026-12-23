"""What one saved login looks like, and the rules its fields must follow."""

from __future__ import annotations

import unicodedata
import uuid
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from typing import Any

from latticevault.errors import EntryError

# The fields a person can edit, with a generous maximum length for each.
FIELD_LIMITS = {
    "site": 200,
    "username": 320,
    "password": 1000,
    "url": 2000,
    "notes": 10_000,
    "folder": 100,
}
# What goes to the other person when sharing. How you sort your own logins does not.
SHARED_FIELDS = tuple(name for name in FIELD_LIMITS if name != "folder")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def clean_fields(raw: Mapping[str, Any]) -> dict[str, str]:
    """Check untrusted input and return only the known fields."""
    fields: dict[str, str] = {}
    for name, limit in FIELD_LIMITS.items():
        if name not in raw:
            continue
        value = raw[name]
        if not isinstance(value, str):
            raise EntryError(f"{name} must be text.")
        if len(value) > limit:
            raise EntryError(f"{name} is too long (maximum {limit} characters).")
        # Invisible control characters could trick a terminal into hiding text.
        allowed = "\r\n\t" if name == "notes" else ""
        if any(unicodedata.category(c) in ("Cc", "Cs") and c not in allowed for c in value):
            raise EntryError(f"{name} contains characters that cannot be saved.")
        # Spaces can be a real part of a password or a note, so leave those alone.
        fields[name] = value if name in ("password", "notes") else value.strip()
    if "site" in fields and not fields["site"]:
        raise EntryError("Site name is required.")
    return fields


@dataclass(frozen=True)
class Entry:
    """One saved login."""

    id: str
    site: str
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    folder: str = ""  # empty means that it is in no folder
    created_at: str = ""
    updated_at: str = ""

    def __repr__(self) -> str:  # keeps passwords out of error messages and logs
        return f"Entry(id={self.id!r}, site={self.site!r})"

    @classmethod
    def create(cls, raw: Mapping[str, Any]) -> Entry:
        fields = clean_fields(raw)
        if "site" not in fields:
            raise EntryError("Site name is required.")
        now = _now()
        return cls(id=uuid.uuid4().hex, created_at=now, updated_at=now, **fields)

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> Entry:
        """Rebuild an entry that was read from a decrypted vault."""
        # Vaults from before version 0.4 have no folders.
        raw = {"folder": "", **raw}
        return cls(**{name: str(raw[name]) for name in cls.__dataclass_fields__})

    def updated(self, raw: Mapping[str, Any]) -> Entry:
        return replace(self, updated_at=_now(), **clean_fields(raw))

    def to_dict(self) -> dict[str, str]:
        return asdict(self)

    def matches(self, query: str) -> bool:
        """Case-insensitive search. Passwords are deliberately not searched."""
        needle = query.casefold()
        searched = (self.site, self.username, self.url, self.folder)
        return any(needle in text.casefold() for text in searched)
