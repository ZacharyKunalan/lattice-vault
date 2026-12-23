"""The vault: a set of entries stored in one encrypted file.

How the keys fit together (docs/DESIGN.md explains why)::

    master password --Argon2id--> master key --HKDF--> wrap key + bind key

    wrap key      encrypts the private key (ML-KEM-768 + X25519)
    private key   opens the sealed vault key, a new random key for each save
    vault key + bind key --HKDF--> body key
    body key      encrypts the entries
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import json
import os
import tempfile
from collections.abc import Mapping
from dataclasses import asdict, replace
from datetime import date
from pathlib import Path
from typing import Any

from latticevault import crypto
from latticevault.crypto import DecryptionError, Identity, KdfParams
from latticevault.entries import Entry, clean_fields
from latticevault.errors import (
    EntryError,
    UnlockError,
    VaultConflictError,
    VaultError,
    VaultFormatError,
)

FORMAT_NAME = "lattice-vault"
FORMAT_VERSION = 1
MIN_MASTER_PASSWORD_LENGTH = 12
MAX_FILE_SIZE = 64 * 1024 * 1024

# Written into every file. A future version can add another set and still know
# how to read old files.
ALGORITHMS = {
    "kdf": "Argon2id",
    "subkeys": "HKDF-SHA256",
    "aead": "AES-256-GCM",
    "key_wrap": "HPKE ML-KEM-768+X25519 / HKDF-SHA256 / AES-256-GCM",
}

_WRAP_PURPOSE = b"lattice-vault/v1/private-key-wrap"
_BIND_PURPOSE = b"lattice-vault/v1/password-bind"
_VAULT_KEY_PURPOSE = b"lattice-vault/v1/vault-key"
_BODY_PURPOSE = b"lattice-vault/v1/body"

_UNLOCK_MESSAGE = "Could not unlock: wrong master password, or the vault file was changed."


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def _canonical(data: Mapping[str, Any]) -> bytes:
    """The same data always gives the same bytes, so it can be authenticated."""
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def check_master_password(password: str) -> None:
    if len(password) < MIN_MASTER_PASSWORD_LENGTH:
        raise VaultError(
            f"The master password needs at least {MIN_MASTER_PASSWORD_LENGTH} characters. "
            "Four or more random words work well."
        )


def backup_name() -> str:
    """A file name with today's date, so that backups sort by age."""
    return f"lattice-vault-backup-{date.today().isoformat()}.lvault"


class Vault:
    """An unlocked vault. Use :meth:`create` or :meth:`unlock` to get one."""

    def __init__(
        self,
        path: Path,
        identity: Identity,
        entries: dict[str, Entry],
        folders: list[str] | None = None,
    ) -> None:
        self.path = path
        self.identity = identity
        self._entries = entries
        self._folders = folders or []
        self._file_digest: bytes | None = None  # None: no file written yet
        self._params: KdfParams
        self._salt: bytes
        self._wrap_key: bytes
        self._bind_key: bytes

    # ---------------------------------------------------------------- opening

    @classmethod
    def create(cls, path: Path, password: str, params: KdfParams | None = None) -> Vault:
        """Make a new, empty vault file. Never overwrites an existing one."""
        check_master_password(password)
        if path.exists():
            raise VaultError(f"A vault already exists at {path}.")
        vault = cls(path, Identity.generate(), {})
        vault._set_password(password, params or KdfParams())
        vault._write({}, [])
        return vault

    @classmethod
    def unlock(cls, path: Path, password: str) -> Vault:
        """Decrypt a vault file with the master password."""
        try:
            if path.stat().st_size > MAX_FILE_SIZE:
                raise VaultFormatError("This file is too large to be a vault.")
            blob = path.read_bytes()
        except FileNotFoundError as exc:
            raise VaultError(f"No vault found at {path}.") from exc

        document = cls._parse(blob)
        try:
            kdf = document["kdf"]
            params = KdfParams(kdf["time_cost"], kdf["memory_kib"], kdf["parallelism"])
            salt = _unb64(kdf["salt"])
            master_key = crypto.derive_master_key(password, salt, params)
            wrap_key = crypto.derive_subkey(master_key, _WRAP_PURPOSE)
            bind_key = crypto.derive_subkey(master_key, _BIND_PURPOSE)

            wrapped = document["wrapped_private_key"]
            identity = Identity.from_bytes(
                crypto.decrypt(
                    wrap_key,
                    _unb64(wrapped["nonce"]),
                    _unb64(wrapped["ciphertext"]),
                    cls._wrap_context(params, salt),
                )
            )
            vault_key = identity.open(_unb64(document["sealed_vault_key"]), _VAULT_KEY_PURPOSE)
            body = document.pop("body")
            plaintext = crypto.decrypt(
                crypto.derive_subkey(vault_key + bind_key, _BODY_PURPOSE),
                _unb64(body["nonce"]),
                _unb64(body["ciphertext"]),
                _canonical(document),
            )
        except DecryptionError as exc:
            raise UnlockError(_UNLOCK_MESSAGE) from exc
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise VaultFormatError("The vault file is damaged.") from exc

        contents = json.loads(plaintext)
        entries = [Entry.from_dict(item) for item in contents["entries"]]
        folders = contents.get("folders", [])  # missing in vaults from before version 0.4
        vault = cls(path, identity, {entry.id: entry for entry in entries}, folders)
        vault._params, vault._salt = params, salt
        vault._wrap_key, vault._bind_key = wrap_key, bind_key
        vault._file_digest = hashlib.sha256(blob).digest()
        return vault

    @staticmethod
    def _parse(blob: bytes) -> dict[str, Any]:
        try:
            document = json.loads(blob)
        except (ValueError, RecursionError) as exc:
            raise VaultFormatError("This is not a Lattice Vault file.") from exc
        if not isinstance(document, dict) or document.get("format") != FORMAT_NAME:
            raise VaultFormatError("This is not a Lattice Vault file.")
        if document.get("version") != FORMAT_VERSION or document.get("algorithms") != ALGORITHMS:
            raise VaultFormatError("This vault was made by a different version of the app.")
        return document

    # ---------------------------------------------------------------- backups

    def backup(self) -> bytes:
        """A copy of the vault file. It stays encrypted with the master password."""
        self._check_unchanged_on_disk()
        return self.path.read_bytes()

    @classmethod
    def restore(cls, path: Path, blob: bytes, password: str) -> Vault:
        """Put a backup in place, after proving that it opens. Never overwrites a vault."""
        if path.exists():
            raise VaultError(f"A vault already exists at {path}.")
        # Test a copy first, so that a wrong password or a broken backup changes nothing.
        with tempfile.TemporaryDirectory(prefix="lattice-vault-") as folder:
            copy = Path(folder) / "backup.lvault"
            _atomic_write(copy, blob)  # still encrypted, so safe to write
            cls.unlock(copy, password)
        _atomic_write(path, blob)
        return cls.unlock(path, password)

    # ---------------------------------------------------------------- entries

    def entries(self, query: str = "") -> list[Entry]:
        """Entries sorted by site name, optionally filtered by a search."""
        found = [entry for entry in self._entries.values() if entry.matches(query)]
        return sorted(found, key=lambda e: (e.site.casefold(), e.username.casefold()))

    def get(self, entry_id: str) -> Entry:
        try:
            return self._entries[entry_id]
        except KeyError as exc:
            raise EntryError("That entry does not exist.") from exc

    def add(self, fields: Mapping[str, Any]) -> Entry:
        return self._save_entry(Entry.create(fields))

    def update(self, entry_id: str, fields: Mapping[str, Any]) -> Entry:
        return self._save_entry(self.get(entry_id).updated(fields))

    def delete(self, entry_id: str) -> None:
        self.get(entry_id)
        remaining = {key: value for key, value in self._entries.items() if key != entry_id}
        self._commit(remaining, self._folders)

    def _save_entry(self, entry: Entry) -> Entry:
        """Save a new or changed entry. A folder that does not exist yet is created."""
        folders = self._folders
        if entry.folder:
            known = self._find_folder(entry.folder)
            if known is None:
                folders = [*folders, entry.folder]
            else:
                entry = replace(entry, folder=known)
        self._commit({**self._entries, entry.id: entry}, folders)
        return entry

    # ---------------------------------------------------------------- folders

    def folders(self) -> list[str]:
        """Folder names in alphabetical order, including empty folders."""
        return sorted(self._folders, key=str.casefold)

    def _find_folder(self, name: str) -> str | None:
        """Upper and lower case do not matter, so "Work" and "work" are one folder."""
        wanted = name.casefold()
        return next((known for known in self._folders if known.casefold() == wanted), None)

    def _existing_folder(self, name: str) -> str:
        known = self._find_folder(name)
        if known is None:
            raise EntryError("That folder does not exist.")
        return known

    @staticmethod
    def _clean_folder_name(name: str) -> str:
        cleaned = clean_fields({"folder": name})["folder"]
        if not cleaned:
            raise EntryError("Give the folder a name.")
        return cleaned

    def create_folder(self, name: str) -> str:
        name = self._clean_folder_name(name)
        if self._find_folder(name) is not None:
            raise EntryError("You already have a folder with that name.")
        self._commit(self._entries, [*self._folders, name])
        return name

    def rename_folder(self, name: str, new_name: str) -> str:
        current = self._existing_folder(name)
        new_name = self._clean_folder_name(new_name)
        if self._find_folder(new_name) not in (None, current):
            raise EntryError("You already have a folder with that name.")
        self._replace_folder(current, new_name)
        return new_name

    def delete_folder(self, name: str) -> None:
        """Remove a folder. The logins in it are kept, outside any folder."""
        self._replace_folder(self._existing_folder(name), "")

    def _replace_folder(self, old: str, new: str) -> None:
        entries = {
            key: replace(entry, folder=new) if entry.folder == old else entry
            for key, entry in self._entries.items()
        }
        folders = [new if known == old else known for known in self._folders]
        self._commit(entries, [known for known in folders if known])

    # --------------------------------------------------------- master password

    def change_master_password(self, current: str, new: str) -> None:
        """Re-encrypt under a new password. The sharing address stays the same."""
        check_master_password(new)
        # Unlocking again proves that the person at the keyboard knows the password.
        Vault.unlock(self.path, current)
        previous = (self._params, self._salt, self._wrap_key, self._bind_key)
        self._set_password(new, self._params)
        try:
            self._write(self._entries, self._folders)
        except BaseException:
            self._params, self._salt, self._wrap_key, self._bind_key = previous
            raise

    def _set_password(self, password: str, params: KdfParams) -> None:
        self._params = params
        self._salt = crypto.random_bytes(crypto.SALT_SIZE)
        master_key = crypto.derive_master_key(password, self._salt, params)
        self._wrap_key = crypto.derive_subkey(master_key, _WRAP_PURPOSE)
        self._bind_key = crypto.derive_subkey(master_key, _BIND_PURPOSE)

    # ----------------------------------------------------------------- saving

    @staticmethod
    def _wrap_context(params: KdfParams, salt: bytes) -> bytes:
        return _canonical(
            {
                "format": FORMAT_NAME,
                "version": FORMAT_VERSION,
                "algorithms": ALGORITHMS,
                "kdf": {**asdict(params), "salt": _b64(salt)},
            }
        )

    def _commit(self, entries: dict[str, Entry], folders: list[str]) -> None:
        """Save first, then update memory, so the two can never disagree."""
        self._write(entries, folders)
        self._entries = entries
        self._folders = folders

    def _write(self, entries: dict[str, Entry], folders: list[str]) -> None:
        nonce, ciphertext = crypto.encrypt(
            self._wrap_key, self.identity.to_bytes(), self._wrap_context(self._params, self._salt)
        )
        vault_key = crypto.random_bytes(crypto.KEY_SIZE)
        document: dict[str, Any] = {
            "format": FORMAT_NAME,
            "version": FORMAT_VERSION,
            "algorithms": ALGORITHMS,
            "kdf": {**asdict(self._params), "salt": _b64(self._salt)},
            "wrapped_private_key": {"nonce": _b64(nonce), "ciphertext": _b64(ciphertext)},
            "sealed_vault_key": _b64(self.identity.public.seal(vault_key, _VAULT_KEY_PURPOSE)),
        }
        plaintext = _canonical(
            {"entries": [entry.to_dict() for entry in entries.values()], "folders": folders}
        )
        # Everything above is authenticated along with the entries, so changing
        # any part of the file makes unlocking fail.
        nonce, ciphertext = crypto.encrypt(
            crypto.derive_subkey(vault_key + self._bind_key, _BODY_PURPOSE),
            plaintext,
            _canonical(document),
        )
        document["body"] = {"nonce": _b64(nonce), "ciphertext": _b64(ciphertext)}

        blob = json.dumps(document, indent=2).encode("utf-8")
        self._check_unchanged_on_disk()
        _atomic_write(self.path, blob)
        self._file_digest = hashlib.sha256(blob).digest()

    def _check_unchanged_on_disk(self) -> None:
        """Avoid silently undoing a change made by another window or command."""
        try:
            current = hashlib.sha256(self.path.read_bytes()).digest()
        except FileNotFoundError:
            current = None
        if current != self._file_digest:
            raise VaultConflictError(
                "The vault file was changed by another program. Lock and unlock, then try again."
            )


def _atomic_write(path: Path, blob: bytes) -> None:
    """Write to a temporary file, then swap it in.

    A crash or power cut leaves either the old vault or the new one, never half
    of each. ``mkstemp`` makes the file readable only by its owner.
    """
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle, temp_name = tempfile.mkstemp(dir=path.parent, prefix=".vault-", suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as temp:
            temp.write(blob)
            temp.flush()
            os.fsync(temp.fileno())
        os.replace(temp_name, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temp_name)
        raise
