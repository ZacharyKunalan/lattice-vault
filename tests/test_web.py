import io
import re
import time

import pytest
from conftest import FAST, GITHUB, PASSWORD

from latticevault import clipboard
from latticevault import web as web_package
from latticevault.crypto import KdfParams
from latticevault.vault import Vault
from latticevault.web.app import create_app


class Browser:
    """A small stand-in for the web page: it keeps cookies and sends the CSRF token."""

    def __init__(self, app):
        self.app = app
        self.client = app.test_client()
        self.csrf = ""

    def page(self, url):
        response = self.client.get(url, follow_redirects=True)
        self.csrf = re.search(r'csrf-token" content="([^"]+)"', response.text)[1]
        return response

    def login(self, password=PASSWORD, **extra):
        self.page("/login")
        data = {"password": password, "csrf_token": self.csrf, **extra}
        response = self.client.post("/login", data=data)
        self.page("/")
        return response

    def api(self, method, url, data=None):
        headers = {"X-CSRFToken": self.csrf}
        return self.client.open(url, method=method, json=data, headers=headers)


@pytest.fixture
def browser(path, vault):
    app = create_app(path)
    yield Browser(app)
    app.extensions["vault_session"].lock()


@pytest.fixture
def unlocked(browser):
    assert browser.login().location == "/"
    return browser


def test_everything_is_closed_before_login(browser):
    browser.page("/login")
    assert browser.client.get("/").location == "/login"
    for rule in browser.app.url_map.iter_rules():
        if not rule.rule.startswith("/api/"):
            continue
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            url = rule.rule.replace("<entry_id>", "x")
            assert browser.api(method, url, {}).status_code == 401, (method, url)


def test_wrong_password_stays_locked(browser):
    assert browser.login("wrong password").location == "/login"
    assert "Wrong master password" not in browser.page("/login").text  # shown once already
    assert not browser.app.extensions["vault_session"].is_unlocked


def test_first_run_creates_a_vault(path, monkeypatch):
    monkeypatch.setattr("latticevault.vault.KdfParams", lambda *a: KdfParams(*(a or (1, 64, 1))))
    browser = Browser(create_app(path))
    assert "Create your vault" in browser.page("/login").text
    assert browser.login(confirm="something different").location == "/login"
    assert not path.exists()
    assert browser.login(confirm=PASSWORD).location == "/"
    assert Vault.unlock(path, PASSWORD).entries() == []
    browser.app.extensions["vault_session"].lock()


def test_entries(unlocked, path, monkeypatch):
    created = unlocked.api("POST", "/api/entries", GITHUB)
    assert created.status_code == 201
    entry_id = created.json["entry"]["id"]

    listing = unlocked.client.get("/api/entries")
    assert listing.json["entries"][0]["site"] == "GitHub"
    assert GITHUB["password"] not in listing.text + created.text
    assert "password" not in listing.json["entries"][0]

    url = f"/api/entries/{entry_id}"
    assert unlocked.api("POST", f"{url}/password").json == {"password": GITHUB["password"]}
    assert unlocked.api("PUT", url, {"password": "changed"}).status_code == 200
    assert Vault.unlock(path, PASSWORD).get(entry_id).password == "changed"

    monkeypatch.setattr(clipboard, "copy_then_clear", lambda _: True)
    assert unlocked.api("POST", f"{url}/copy").json == {"copied": True}
    monkeypatch.setattr(clipboard, "copy_then_clear", lambda _: False)
    assert unlocked.api("POST", f"{url}/copy").json == {"copied": False, "password": "changed"}

    assert unlocked.api("DELETE", url).status_code == 200
    assert unlocked.api("DELETE", url).status_code == 400
    assert unlocked.client.get("/api/entries").json["entries"] == []


def test_bad_requests_get_a_clear_message(unlocked):
    for data in ({}, {"site": 1}, {"site": ""}, [], "text"):
        response = unlocked.api("POST", "/api/entries", data)
        assert response.status_code == 400
        assert response.json["error"]
    for length in (3, "20", True, None):
        assert unlocked.api("POST", "/api/generate", {"length": length}).status_code == 400
    assert len(unlocked.api("POST", "/api/generate", {}).json["password"]) == 20


def test_csrf_token_is_required(unlocked, path):
    unlocked.csrf = "wrong"
    assert unlocked.api("POST", "/api/entries", GITHUB).status_code == 401
    assert unlocked.client.post("/login", data={"password": PASSWORD}).location == "/login"
    assert Vault.unlock(path, PASSWORD).entries() == []


def test_other_host_names_are_refused(browser):
    for host in ("evil.example", "127.0.0.1.evil.example:8765", "192.168.1.5"):
        assert browser.client.get("/login", headers={"Host": host}).status_code == 403
    for host in ("127.0.0.1:8765", "localhost:8765"):
        assert browser.client.get("/login", headers={"Host": host}).status_code == 200


def test_security_headers_and_cookie(browser):
    response = browser.client.get("/login")
    policy = response.headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy
    assert "unsafe" not in policy
    assert response.headers["Cache-Control"] == "no-store"
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_listens_on_this_computer_only():
    assert web_package.HOST == "127.0.0.1"


def test_lock_button(unlocked):
    unlocked.client.post("/lock", data={"csrf_token": unlocked.csrf})
    assert unlocked.client.get("/api/entries").status_code == 401
    assert not unlocked.app.extensions["vault_session"].is_unlocked


def test_a_new_login_ends_the_old_one(unlocked):
    second = Browser(unlocked.app)
    second.login()
    assert second.client.get("/api/entries").status_code == 200
    assert unlocked.client.get("/api/entries").status_code == 401


def test_locks_by_itself_without_any_request(path, vault):
    browser = Browser(create_app(path, lock_after_seconds=0.6))
    browser.login()
    session = browser.app.extensions["vault_session"]
    for _ in range(3):  # activity keeps it open past the limit
        time.sleep(0.3)
        assert browser.api("POST", "/api/ping").status_code == 200
    deadline = time.monotonic() + 5
    while session.is_unlocked and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not session.is_unlocked
    assert browser.client.get("/api/entries").status_code == 401


def test_change_master_password(unlocked, path):
    new = "a brand new password"
    url = "/api/master-password"
    assert unlocked.api("POST", url, {"current": "wrong", "new": new}).status_code == 400
    assert unlocked.api("POST", url, {"current": PASSWORD, "new": "short"}).status_code == 400
    assert unlocked.api("POST", url, {"current": PASSWORD, "new": new}).status_code == 200
    Vault.unlock(path, new)


def test_share_and_receive(unlocked, tmp_path):
    entry_id = unlocked.api("POST", "/api/entries", GITHUB).json["entry"]["id"]
    bob_path = tmp_path / "bob.lvault"
    Vault.create(bob_path, PASSWORD, FAST)
    bob = Browser(create_app(bob_path))
    bob.login()

    mine = bob.client.get("/api/address").json
    checked = unlocked.api("POST", "/api/address/check", {"address": mine["address"]})
    assert checked.json["fingerprint"] == mine["fingerprint"]
    url = f"/api/entries/{entry_id}/share"
    shared = unlocked.api("POST", url, {"address": mine["address"]}).json["shared"]

    preview = bob.api("POST", "/api/receive", {"shared": shared})
    assert preview.json == {"site": "GitHub", "username": GITHUB["username"]}
    assert bob.client.get("/api/entries").json["entries"] == []
    assert bob.api("POST", "/api/receive", {"shared": shared, "save": True}).status_code == 201
    assert Vault.unlock(bob_path, PASSWORD).entries()[0].password == GITHUB["password"]
    assert unlocked.api("POST", "/api/receive", {"shared": shared}).status_code == 400
    assert unlocked.api("POST", url, {"address": "junk"}).status_code == 400
    bob.app.extensions["vault_session"].lock()


def test_change_made_elsewhere_is_reported(unlocked, path):
    Vault.unlock(path, PASSWORD).add(GITHUB)
    assert unlocked.api("POST", "/api/entries", {"site": "x"}).status_code == 409


def test_app_window_opens_only_web_links(path, vault, monkeypatch):
    opened = []
    monkeypatch.setattr("webbrowser.open", opened.append)
    ids = [
        vault.add({"site": "x", "url": url}).id
        for url in ("https://ok.example", "file:///C:/Windows/calc.exe", "javascript:alert(1)", "")
    ]
    for desktop in (False, True):
        browser = Browser(create_app(path, desktop=desktop))
        browser.login()
        for entry_id in ids:
            browser.api("POST", f"/api/entries/{entry_id}/open")
        browser.app.extensions["vault_session"].lock()
    assert opened == ["https://ok.example"]


def test_backup_and_restore(unlocked, tmp_path, vault):
    unlocked.api("POST", "/api/entries", GITHUB)
    saved = unlocked.api("POST", "/api/backup")
    assert saved.status_code == 200
    assert ".lvault" in saved.headers["Content-Disposition"]
    assert b"GitHub" not in saved.data

    new_path = tmp_path / "new.lvault"
    fresh = Browser(create_app(new_path))
    assert "Restore from a backup" in fresh.page("/login").text

    def restore(blob, password):
        fresh.page("/login")
        data = {"csrf_token": fresh.csrf, "password": password}
        data["backup"] = (io.BytesIO(blob), "x.lvault")
        return fresh.client.post("/restore", data=data).location

    assert restore(saved.data, "wrong password") == "/login"
    assert restore(b"junk", PASSWORD) == "/login"
    assert not new_path.exists()
    assert restore(saved.data, PASSWORD) == "/"
    assert fresh.client.get("/api/entries").json["entries"][0]["site"] == "GitHub"
    fresh.app.extensions["vault_session"].lock()


def test_restore_cannot_replace_a_vault(browser, path):
    before = path.read_bytes()
    assert "Restore from a backup" not in browser.page("/login").text
    data = {"csrf_token": browser.csrf, "password": PASSWORD}
    data["backup"] = (io.BytesIO(before), "x.lvault")
    assert browser.client.post("/restore", data=data).location == "/login"
    assert path.read_bytes() == before


def test_a_large_backup_can_be_restored(path):
    """Other requests are limited to 512 KB. A full vault may be larger."""
    big = Vault.create(path, PASSWORD, FAST)
    blob = big.backup() + b" " * 900_000  # spaces at the end do not change a JSON file
    path.unlink()
    browser = Browser(create_app(path))
    browser.page("/login")
    data = {"csrf_token": browser.csrf, "password": PASSWORD}
    data["backup"] = (io.BytesIO(blob), "x.lvault")
    assert browser.client.post("/restore", data=data).location == "/"
    browser.app.extensions["vault_session"].lock()
    assert browser.client.post("/login", data={"password": "x" * 600_000}).location == "/login"
    assert "too large" in browser.page("/login").text


def test_errors_are_json(unlocked):
    for method, url, status in (("GET", "/nope", 404), ("GET", "/api/generate", 405)):
        response = unlocked.api(method, url)
        assert response.status_code == status
        assert response.json["error"]
    too_big = unlocked.api("POST", "/api/entries", {"site": "x" * 600_000})
    assert too_big.status_code in (400, 413)
    assert too_big.json["error"]


def test_folders(unlocked, path):
    assert unlocked.api("POST", "/api/folders", {"name": "Project A"}).status_code == 201
    assert unlocked.api("POST", "/api/folders", {"name": "project a"}).status_code == 400
    assert unlocked.api("POST", "/api/folders", {"name": 5}).status_code == 400
    entry = unlocked.api("POST", "/api/entries", {**GITHUB, "folder": "Project A"}).json["entry"]
    assert unlocked.api("GET", "/api/entries").json["folders"] == ["Project A"]

    names = {"name": "Project A", "new_name": "Project B"}
    assert unlocked.api("PUT", "/api/folders", names).json["folder"] == "Project B"
    assert unlocked.api("DELETE", "/api/folders", {"name": "Project B"}).status_code == 200
    listing = unlocked.api("GET", "/api/entries").json
    assert listing["folders"] == []
    assert [(item["id"], item["folder"]) for item in listing["entries"]] == [(entry["id"], "")]


def test_folder_names_never_become_folders_on_the_disk(unlocked, path):
    before = sorted(path.parent.iterdir())
    for name in ("../outside", "/etc/passwd", "C:\\Windows\\system.ini"):
        assert unlocked.api("POST", "/api/folders", {"name": name}).json == {"folder": name}
    assert sorted(path.parent.iterdir()) == before
    assert not (path.parent.parent / "outside").exists()
