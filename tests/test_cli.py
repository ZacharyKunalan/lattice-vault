import pytest
from click.testing import CliRunner
from conftest import GITHUB, PASSWORD

from latticevault import cli, clipboard
from latticevault.vault import Vault


@pytest.fixture
def run(path):
    def _run(*args, typed="", vault_path=path):
        return CliRunner().invoke(cli.main, ["--vault", str(vault_path), *args], input=typed)

    return _run


def test_init_then_unlock(run, path):
    result = run("init", typed=f"{PASSWORD}\n{PASSWORD}\n")
    assert result.exit_code == 0, result.output
    assert PASSWORD not in result.output
    assert Vault.unlock(path, PASSWORD).entries() == []


def test_add_get_list_edit_delete(run, vault, path):
    typed = f"{PASSWORD}\nGitHub\nme@example.com\nhunter2\n\n\n"
    assert run("add", typed=typed).exit_code == 0
    assert "me@example.com" in run("list", typed=f"{PASSWORD}\n").output
    shown = run("get", "git", "--show", typed=f"{PASSWORD}\n")
    assert "hunter2" in shown.output

    edited = run("edit", "github", typed=f"{PASSWORD}\n\nnew@example.com\n\n\n\n")
    assert edited.exit_code == 0, edited.output
    entry = Vault.unlock(path, PASSWORD).entries()[0]
    assert (entry.username, entry.password) == ("new@example.com", "hunter2")

    assert run("delete", "github", typed=f"{PASSWORD}\nn\n").exit_code == 1
    assert run("delete", "github", typed=f"{PASSWORD}\ny\n").exit_code == 0
    assert "Nothing found" in run("list", typed=f"{PASSWORD}\n").output


def test_add_can_generate_a_password(run, vault, path):
    run("add", typed=f"{PASSWORD}\nSite\n\n\n\n\n")
    assert len(Vault.unlock(path, PASSWORD).entries()[0].password) == 20


def test_get_copies_then_clears(run, vault, monkeypatch):
    vault.add(GITHUB)
    events = []
    monkeypatch.setattr(clipboard, "copy", lambda text: events.append(("copy", text)) or True)
    monkeypatch.setattr(clipboard, "clear_if_still", lambda text: events.append(("clear", text)))
    monkeypatch.setattr(cli.time, "sleep", lambda seconds: events.append(("wait", seconds)))
    result = run("get", "github", typed=f"{PASSWORD}\n")
    assert events == [("copy", GITHUB["password"]), ("wait", 30), ("clear", GITHUB["password"])]
    assert GITHUB["password"] not in result.output


def test_problems_are_one_clear_line(run, vault, path):
    wrong = run("list", typed="wrong password\n")
    assert wrong.exit_code == 1
    assert "wrong master password" in wrong.output
    assert "Traceback" not in wrong.output
    assert "vault init" in run("list", vault_path=path.parent / "none").output


def test_change_master_password(run, vault, path):
    new = "a brand new password"
    assert run("change-master-password", typed=f"{PASSWORD}\n{new}\n{new}\n").exit_code == 0
    Vault.unlock(path, new)


def test_share_between_two_vaults(run, vault, tmp_path):
    vault.add(GITHUB)
    bob_path = tmp_path / "bob.lvault"
    from conftest import FAST

    Vault.create(bob_path, PASSWORD, FAST)
    address, shared = tmp_path / "bob.lvaddress", tmp_path / "for-bob.lvshare"

    made = run("address", "--out", str(address), typed=f"{PASSWORD}\n", vault_path=bob_path)
    assert made.exit_code == 0, made.output
    sent = run(
        "share", "github", "--to", str(address), "--out", str(shared), typed=f"{PASSWORD}\ny\n"
    )
    assert sent.exit_code == 0, sent.output
    got = run("receive", "--from", str(shared), typed=f"{PASSWORD}\ny\n", vault_path=bob_path)
    assert got.exit_code == 0, got.output
    entry = Vault.unlock(bob_path, PASSWORD).entries()[0]
    assert entry.password == GITHUB["password"]
    assert run("receive", "--from", str(shared), typed=f"{PASSWORD}\ny\n").exit_code == 1


def test_generate(run):
    assert len(run("generate", "--length", "32").output.strip()) == 32
    assert run("generate", "--length", "3").exit_code == 1


def test_backup_and_restore(run, vault, tmp_path):
    vault.add(GITHUB)
    folder = tmp_path / "usb"
    folder.mkdir()
    assert run("backup", str(folder), typed=f"{PASSWORD}\n").exit_code == 0
    [saved] = folder.iterdir()
    again = run("backup", str(folder), typed=f"{PASSWORD}\n")
    assert again.exit_code == 1 and "already exists" in again.output

    new = tmp_path / "new.lvault"
    result = run("restore", str(saved), typed=f"{PASSWORD}\n", vault_path=new)
    assert "Restored 1 login" in result.output
    assert run("restore", str(saved), typed=f"{PASSWORD}\n").exit_code == 1


def test_folders(run, vault, path):
    vault.add(GITHUB)
    assert "No folders" in run("folders", typed=f"{PASSWORD}\n").output
    moved = run("move", "github", "Project A", typed=f"{PASSWORD}\n")
    assert "Moved GitHub to Project A" in moved.output
    run("add", "--folder", "project a", typed=f"{PASSWORD}\nKey\n\nabc\n\n\n")
    assert "Project A  (2)" in run("folders", typed=f"{PASSWORD}\n").output
    assert "out of its folder" in run("move", "github", typed=f"{PASSWORD}\n").output
    listed = run("list", "--folder", "Project A", typed=f"{PASSWORD}\n").output
    assert "Key" in listed and "GitHub" not in listed
