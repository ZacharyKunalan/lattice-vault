"""Runs the web app with fake data, so that OWASP ZAP can attack it.

GitHub Actions uses this. It signs in by itself and writes what ZAP needs:
an API description, and the session cookie and CSRF token to send along, because a
scan that only sees the login page would test very little.
"""

import json
import re
import sys
import tempfile
import threading
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, build_opener

import waitress

from latticevault.vault import Vault
from latticevault.web.app import create_app

PASSWORD = "demo password only"  # noqa: S105 - protects nothing but fake data
PORT = 8765
URL = f"http://127.0.0.1:{PORT}"


def describe_api(app, entry_id, address, shared):
    """An OpenAPI document made from the app's real routes, so none is forgotten."""
    examples = {
        "site": "Example",
        "username": "me",
        "password": "fake",
        "url": "https://example.com",
        "notes": "note",
        "folder": "Project",
        "name": "Project",
        "new_name": "Project",
        "length": 20,
        "symbols": True,
        "address": address,
        "shared": shared,
        "save": False,
        "current": "wrong password",
        "new": "another long password",
    }
    fields = {
        "add_entry": ["site", "username", "password", "url", "notes", "folder"],
        "edit_entry": ["site", "username", "password", "url", "notes", "folder"],
        "create_folder": ["name"],
        "rename_folder": ["name", "new_name"],
        "delete_folder": ["name"],
        "generate": ["length", "symbols"],
        "check_address": ["address"],
        "share_entry": ["address"],
        "receive": ["shared", "save"],
        "change_master_password": ["current", "new"],
    }
    paths = {}
    for rule in app.url_map.iter_rules():
        if not rule.rule.startswith("/api/"):
            continue
        for method in rule.methods - {"HEAD", "OPTIONS"}:
            operation = {
                "operationId": f"{rule.endpoint}_{method}".lower(),
                "responses": {"200": {"description": "OK"}},
            }
            if "<entry_id>" in rule.rule:
                operation["parameters"] = [
                    {
                        "name": "entry_id",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                        "example": "missing" if method == "DELETE" else entry_id,
                    }
                ]
            if rule.endpoint in fields:
                example = {name: examples[name] for name in fields[rule.endpoint]}
                kinds = {str: "string", int: "integer", bool: "boolean"}
                schema = {
                    "type": "object",
                    "properties": {
                        name: {"type": kinds[type(value)], "example": value}
                        for name, value in example.items()
                    },
                }
                operation["requestBody"] = {
                    "content": {"application/json": {"schema": schema, "example": example}}
                }
            path = rule.rule.replace("<entry_id>", "{entry_id}")
            paths.setdefault(path, {})[method.lower()] = operation
    return {
        "openapi": "3.0.0",
        "info": {"title": "Lattice Vault", "version": "1"},
        "servers": [{"url": URL}],
        "paths": paths,
    }


def main(output):
    from latticevault import sharing

    path = Path(tempfile.mkdtemp()) / "zap.lvault"
    vault = Vault.create(path, PASSWORD)
    entry = vault.add({"site": "Example", "username": "me", "password": "fake"})
    address = sharing.address_of(vault.identity.public)
    shared = sharing.share_entry(entry, vault.identity.public)
    app = create_app(path, lock_after_seconds=3600)
    server = waitress.create_server(app, host="127.0.0.1", port=PORT)
    threading.Thread(target=server.run, daemon=True).start()

    cookies = CookieJar()
    browser = build_opener(HTTPCookieProcessor(cookies))

    def csrf_token():
        page = browser.open(f"{URL}/").read().decode()
        return re.search(r'csrf-token" content="([^"]+)"', page)[1]

    form = urlencode({"password": PASSWORD, "csrf_token": csrf_token()}).encode()
    browser.open(f"{URL}/login", form)
    token = csrf_token()
    cookie = "; ".join(f"{item.name}={item.value}" for item in cookies)

    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    (output / "openapi.json").write_text(json.dumps(describe_api(app, entry.id, address, shared)))
    # ZAP's "replacer" adds these headers to every request it sends.
    lines = []
    for number, (name, value) in enumerate([("Cookie", cookie), ("X-CSRFToken", token)]):
        rule = f"replacer.full_list({number})"
        lines += [
            f"{rule}.description=auth{number}",
            f"{rule}.enabled=true",
            f"{rule}.matchtype=REQ_HEADER",
            f"{rule}.matchstr={name}",
            f"{rule}.regex=false",
            f"{rule}.replacement={value}",
        ]
    (output / "zap.properties").write_text("\n".join(lines))
    print("Ready", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main(sys.argv[1])
