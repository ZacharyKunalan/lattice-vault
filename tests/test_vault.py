import base64
import json
import os
import shutil
from dataclasses import replace
from pathlib import Path

import pytest
from conftest import FAST, GITHUB, PASSWORD

from latticevault import vault as vault_module
from latticevault.errors import (
    EntryError,
    UnlockError,
    VaultConflictError,
    VaultError,
    VaultFormatError,
)
from latticevault.vault import Vault


def test_saved_entries_come_back(vault, path):
    entry = vault.add(GITHUB)
    reopened = Vault.unlock(path, PASSWORD)
    assert reopened.get(entry.id) == entry
    assert reopened.get(entry.id).password == GITHUB["password"]


def test_update_search_delete(vault, path):
    github = vault.add(GITHUB)
    vault.add({"site": "Bank", "username": "me"})
    vault.update(github.id, {"password": "new"})
    reopened = Vault.unlock(path, PASSWORD)
    assert [e.site for e in reopened.entries()] == ["Bank", "GitHub"]
    assert [e.site for e in reopened.entries("EXAMPLE.com")] == ["GitHub"]
    assert reopened.entries("new") == []  # passwords are not searchable
    assert reopened.get(github.id).password == "new"
    assert reopened.get(github.id).username == GITHUB["username"]
    reopened.delete(github.id)
    assert len(Vault.unlock(path, PASSWORD).entries()) == 1


def test_wrong_password_fails(vault, path):
    for wrong in ("", "wrong", PASSWORD + " ", PASSWORD.upper()):
        with pytest.raises(UnlockError):
            Vault.unlock(path, wrong)


def test_nothing_readable_in_the_file(vault, path):
    vault.add(GITHUB)
    blob = path.read_bytes()
    for value in ("GitHub", "demo@example.com", "s3cret", PASSWORD):
        assert value.encode() not in blob


def _leaves(node, trail=()):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _leaves(value, (*trail, key))
    else:
        yield trail, node


def test_changing_any_part_of_the_file_is_detected(vault, path):
    vault.add(GITHUB)
    original = json.loads(path.read_text())
    leaves = list(_leaves(original))
    assert len(leaves) == 15
    for trail, value in leaves:
        document = json.loads(json.dumps(original))
        target = document
        for key in trail[:-1]:
            target = target[key]
        if isinstance(value, int):
            target[trail[-1]] = value + 8
        elif trail[0] in ("format", "algorithms"):
            target[trail[-1]] = value + "x"
        else:
            raw = bytearray(base64.b64decode(value))
            raw[len(raw) // 2] ^= 1
            target[trail[-1]] = base64.b64encode(raw).decode()
        path.write_text(json.dumps(document))
        with pytest.raises((UnlockError, VaultFormatError)):
            Vault.unlock(path, PASSWORD)


def test_public_key_alone_cannot_forge_a_vault(vault, path):
    """Anyone with the sharing address can seal a vault key of their own.

    They still cannot make a file that unlocks, because the body key also needs a
    secret that comes from the master password.
    """
    from latticevault import crypto

    document = json.loads(path.read_text())
    fake_key = crypto.random_bytes(32)
    sealed = vault.identity.public.seal(fake_key, vault_module._VAULT_KEY_PURPOSE)
    document["sealed_vault_key"] = base64.b64encode(sealed).decode()
    del document["body"]
    nonce, body = crypto.encrypt(
        crypto.derive_subkey(fake_key, vault_module._BODY_PURPOSE),
        b'{"entries":[]}',
        vault_module._canonical(document),
    )
    document["body"] = {
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(body).decode(),
    }
    path.write_text(json.dumps(document))
    with pytest.raises(UnlockError):
        Vault.unlock(path, PASSWORD)


@pytest.mark.parametrize(
    "content", [b"", b"hello", b"[]", b"{}", b"\xff\xfe", b"[" * 100_000, b'{"format":[]}']
)
def test_other_files_are_rejected(path, content):
    path.write_bytes(content)
    with pytest.raises(VaultFormatError):
        Vault.unlock(path, PASSWORD)


def test_missing_parts_and_newer_versions_are_rejected(vault, path):
    original = json.loads(path.read_text())
    for key in original:
        path.write_text(json.dumps({k: v for k, v in original.items() if k != key}))
        with pytest.raises(VaultFormatError):
            Vault.unlock(path, PASSWORD)
    path.write_text(json.dumps({**original, "version": 2}))
    with pytest.raises(VaultFormatError, match="different version"):
        Vault.unlock(path, PASSWORD)


def test_change_master_password(vault, path):
    entry = vault.add(GITHUB)
    address = vault.identity.public.raw
    with pytest.raises(UnlockError):
        vault.change_master_password("not the password", "a brand new password")
    vault.change_master_password(PASSWORD, "a brand new password")
    with pytest.raises(UnlockError):
        Vault.unlock(path, PASSWORD)
    reopened = Vault.unlock(path, "a brand new password")
    assert reopened.get(entry.id) == entry
    assert reopened.identity.public.raw == address
    vault.add({"site": "Still works"})
    assert len(Vault.unlock(path, "a brand new password").entries()) == 2


def test_failed_password_change_keeps_the_old_one(vault, path, monkeypatch):
    def broken(*_):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(vault_module, "_atomic_write", broken)
        with pytest.raises(OSError):
            vault.change_master_password(PASSWORD, "a brand new password")
    vault.add(GITHUB)
    assert len(Vault.unlock(path, PASSWORD).entries()) == 1


def test_short_master_password_is_refused(path):
    with pytest.raises(VaultError):
        Vault.create(path, "short", FAST)
    assert not path.exists()


def test_create_never_overwrites(vault, path):
    before = path.read_bytes()
    with pytest.raises(VaultError):
        Vault.create(path, PASSWORD, FAST)
    assert path.read_bytes() == before


def test_change_by_another_program_is_not_overwritten(vault, path):
    other = Vault.unlock(path, PASSWORD)
    other.add(GITHUB)
    with pytest.raises(VaultConflictError):
        vault.add({"site": "Lost update"})
    assert vault.entries() == []  # memory matches what was saved
    assert [e.site for e in Vault.unlock(path, PASSWORD).entries()] == ["GitHub"]


def test_failed_save_leaves_the_old_file(vault, path, monkeypatch):
    before = path.read_bytes()

    def broken(*_):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", broken)
    with pytest.raises(OSError):
        vault.add(GITHUB)
    assert path.read_bytes() == before
    assert list(path.parent.iterdir()) == [path]  # no temporary file left behind


@pytest.mark.skipif(os.name == "nt", reason="Windows does not use these permission bits")
def test_file_is_private_to_its_owner(vault, path):
    assert path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"site": "  "},
        {"site": 5},
        {"site": "x" * 201},
        {"site": "evil\x1b[2J"},
        {"site": "ok", "notes": "\x00"},
        {"site": "ok", "password": "\ud800"},
    ],
)
def test_bad_fields_are_refused(vault, fields):
    with pytest.raises(EntryError):
        vault.add(fields)


def test_password_is_not_in_error_output(vault):
    assert GITHUB["password"] not in repr(vault.add(GITHUB))


def test_version_1_files_stay_readable(tmp_path):
    """A real file made by version 0.1.0. If this fails, old vaults no longer open."""
    copy = tmp_path / "golden.lvault"
    shutil.copy(Path(__file__).parent / "data" / "golden-v1.json", copy)
    old = Vault.unlock(copy, PASSWORD)
    entry = old.entries()[0]
    assert {name: getattr(entry, name) for name in GITHUB} == GITHUB
    assert (old.folders(), entry.folder) == ([], "")  # made before folders existed
    old.update(entry.id, {"folder": "Project A"})
    assert Vault.unlock(copy, PASSWORD).folders() == ["Project A"]


def test_backup_and_restore(vault, path, tmp_path):
    entry = vault.add(GITHUB)
    blob = vault.backup()
    vault.delete(entry.id)
    vault.change_master_password(PASSWORD, "a brand new password")

    new_home = tmp_path / "new" / "vault.lvault"
    with pytest.raises(UnlockError):  # a backup keeps the password it was made with
        Vault.restore(new_home, blob, "a brand new password")
    with pytest.raises(VaultFormatError):
        Vault.restore(new_home, b"not a vault", PASSWORD)
    assert not new_home.exists()
    restored = Vault.restore(new_home, blob, PASSWORD)
    assert restored.entries() == [entry]
    assert restored.identity.public.raw == vault.identity.public.raw


def test_restore_never_overwrites(vault, path):
    before = path.read_bytes()
    with pytest.raises(VaultError):
        Vault.restore(path, before, PASSWORD)
    assert path.read_bytes() == before


def test_folders_keep_logins_together(path, vault):
    vault.create_folder("  Project A ")
    key = vault.add({"site": "API key", "folder": "project a"})
    other = vault.add({"site": "Server", "folder": "Project B"})  # makes the folder
    assert key.folder == "Project A"  # one folder, however it is typed
    assert [entry.site for entry in vault.entries("project a")] == ["API key"]

    reopened = Vault.unlock(path, PASSWORD)
    assert reopened.folders() == ["Project A", "Project B"]
    assert reopened.get(other.id).folder == "Project B"

    reopened.rename_folder("Project A", "PROJECT A")
    assert reopened.get(key.id).folder == "PROJECT A"
    reopened.delete_folder("PROJECT A")
    kept = Vault.unlock(path, PASSWORD)
    assert kept.folders() == ["Project B"]
    assert kept.get(key.id) == replace(key, folder="")


def test_folder_names_are_checked(vault):
    vault.create_folder("One")
    vault.create_folder("Two")
    for action in (
        lambda: vault.create_folder("one"),
        lambda: vault.create_folder("  "),
        lambda: vault.create_folder("x" * 101),
        lambda: vault.create_folder("a\nb"),
        lambda: vault.rename_folder("One", "two"),
        lambda: vault.rename_folder("One", ""),
        lambda: vault.rename_folder("Missing", "Three"),
        lambda: vault.delete_folder("Missing"),
        lambda: vault.delete_folder(""),
    ):
        with pytest.raises(EntryError):
            action()
    assert vault.folders() == ["One", "Two"]


def test_folders_survive_a_password_change_and_a_backup(path, vault):
    vault.create_folder("Empty")
    vault.add({"site": "Key", "folder": "Full"})
    vault.change_master_password(PASSWORD, "another long password")
    restored = Vault.restore(
        path.with_name("restored.lvault"), vault.backup(), "another long password"
    )
    assert restored.folders() == ["Empty", "Full"]
    assert restored.entries()[0].folder == "Full"
