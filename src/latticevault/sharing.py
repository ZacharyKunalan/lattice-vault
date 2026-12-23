"""Send one password to another person. This is where post-quantum matters.

1. The receiver gives out their *sharing address* (a public key, not secret).
2. The sender encrypts one entry to that address.
3. The result is safe to send by email or chat. Only the receiver can open it.

Someone could record that message today and keep it until a quantum computer
exists ("harvest now, decrypt later"). ML-KEM-768 is there to stop that.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json

from latticevault.crypto import DecryptionError, Identity, PublicKey
from latticevault.entries import SHARED_FIELDS, Entry, clean_fields
from latticevault.errors import EntryError, ShareError

ADDRESS_PREFIX = "lvaddr1."
SHARE_PREFIX = "lvshare1."
_CHECKSUM_SIZE = 4
_MAX_TEXT = 200_000
_PAD_TO = 512
_PURPOSE = b"lattice-vault/v1/share"


def _encode(prefix: str, data: bytes) -> str:
    return prefix + base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decode(prefix: str, text: str, problem: str) -> bytes:
    compact = "".join(text.split())  # chat apps and terminals like to add line breaks
    if len(compact) > _MAX_TEXT or not compact.startswith(prefix):
        raise ShareError(problem)
    body = compact.removeprefix(prefix)
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ShareError(problem) from exc


def address_of(key: PublicKey) -> str:
    """The text a person gives to others so they can share passwords with them."""
    checksum = hashlib.sha256(key.raw).digest()[:_CHECKSUM_SIZE]
    return _encode(ADDRESS_PREFIX, key.raw + checksum)


def parse_address(text: str) -> PublicKey:
    problem = "That is not a complete sharing address. Copy the whole text and try again."
    data = _decode(ADDRESS_PREFIX, text, problem)
    raw, checksum = data[:-_CHECKSUM_SIZE], data[-_CHECKSUM_SIZE:]
    if hashlib.sha256(raw).digest()[:_CHECKSUM_SIZE] != checksum:
        raise ShareError(problem)
    try:
        return PublicKey(raw)
    except ValueError as exc:
        raise ShareError(problem) from exc


def fingerprint(key: PublicKey) -> str:
    """A short code two people can compare by phone to rule out a swapped address."""
    digest = hashlib.sha256(key.raw).hexdigest()[:32].upper()
    return " ".join(digest[i : i + 4] for i in range(0, len(digest), 4))


def share_entry(entry: Entry, recipient: PublicKey) -> str:
    """Encrypt one entry so that only the recipient can read it."""
    payload = json.dumps({name: getattr(entry, name) for name in SHARED_FIELDS}).encode("utf-8")
    # Trailing spaces round the size up, so the length says little about the password.
    payload += b" " * (-len(payload) % _PAD_TO)
    return _encode(SHARE_PREFIX, recipient.seal(payload, _PURPOSE))


def open_share(text: str, identity: Identity) -> dict[str, str]:
    """Decrypt a shared entry. The fields come from someone else: treat them as untrusted."""
    sealed = _decode(SHARE_PREFIX, text, "That is not a shared password from Lattice Vault.")
    try:
        payload = json.loads(identity.open(sealed, _PURPOSE))
        if not isinstance(payload, dict) or "site" not in payload:
            raise ShareError("The shared password is damaged.")
        return clean_fields({name: payload[name] for name in SHARED_FIELDS if name in payload})
    except DecryptionError as exc:
        raise ShareError(
            "Could not open this. It was made for a different vault, or it was changed on the way."
        ) from exc
    except (EntryError, ValueError, RecursionError) as exc:
        raise ShareError("The shared password is damaged.") from exc
