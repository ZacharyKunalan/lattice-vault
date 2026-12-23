"""Fuzzing: throw large amounts of random and broken input at the app.

The rule everywhere is the same. Bad input must give a clear, expected error. It
must never crash, and never return data that is not genuine.

A normal test run tries a few hundred inputs per test. For a deep run, use
``pytest tests/test_fuzz.py`` with the environment variable ``FUZZ`` set to ``deep``.
"""

import copy
import json
import os
import re

import pytest
from conftest import FAST, GITHUB, PASSWORD
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from latticevault import crypto, sharing
from latticevault.crypto import Identity
from latticevault.entries import FIELD_LIMITS, SHARED_FIELDS, Entry
from latticevault.errors import EntryError, ShareError, VaultError
from latticevault.vault import Vault
from latticevault.web.app import create_app

common = {
    "deadline": None,
    "suppress_health_check": [HealthCheck.function_scoped_fixture, HealthCheck.too_slow],
}
settings.register_profile("quick", max_examples=200, **common)
settings.register_profile("deep", max_examples=20_000, **common)
settings.load_profile(os.environ.get("FUZZ", "quick"))

anything = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats() | st.text(),
    lambda inner: st.lists(inner, max_size=4) | st.dictionaries(st.text(), inner, max_size=4),
    max_leaves=10,
)
IDENTITY = Identity.generate()


@pytest.fixture(scope="module")
def sample(tmp_path_factory):
    """A small genuine vault file."""
    path = tmp_path_factory.mktemp("fuzz") / "sample.lvault"
    vault = Vault.create(path, PASSWORD, FAST)
    vault.add(GITHUB)
    return path.read_bytes()


@pytest.fixture(autouse=True)
def cheap_argon2(monkeypatch):
    """Random settings may ask for 1 GB of memory, which is allowed but slow to test."""
    real = crypto.derive_master_key
    monkeypatch.setattr(
        crypto,
        "derive_master_key",
        lambda password, salt, params: real(password, salt.ljust(8, b"\0"), FAST),
    )


def unlock_must_fail_or_be_genuine(path, blob):
    path.write_bytes(blob)
    try:
        vault = Vault.unlock(path, PASSWORD)
    except VaultError:
        return
    entry = vault.entries()[0]
    assert {name: getattr(entry, name) for name in GITHUB} == GITHUB


@given(blob=st.binary(max_size=500))
def test_random_bytes_as_a_vault(path, blob):
    path.write_bytes(blob)
    with pytest.raises(VaultError):
        Vault.unlock(path, PASSWORD)


@given(data=st.data())
def test_vault_file_with_random_bytes_changed(path, sample, data):
    blob = bytearray(sample)
    for _ in range(data.draw(st.integers(1, 4))):
        blob[data.draw(st.integers(0, len(blob) - 1))] = data.draw(st.integers(0, 255))
    cut = data.draw(st.none() | st.integers(0, len(blob)))
    unlock_must_fail_or_be_genuine(path, bytes(blob[:cut]))


@given(data=st.data())
def test_vault_file_with_a_part_replaced(path, sample, data):
    document = json.loads(sample)
    target = document
    key = data.draw(st.sampled_from(sorted(target)))
    while isinstance(target[key], dict) and data.draw(st.booleans()):
        target = target[key]
        key = data.draw(st.sampled_from(sorted(target)))
    target[key] = data.draw(anything)
    unlock_must_fail_or_be_genuine(path, json.dumps(document).encode())


@given(contents=anything)
def test_any_contents_inside_a_genuine_share(contents):
    """The sender is not trusted, so even a correctly encrypted share can be hostile."""
    sealed = IDENTITY.public.seal(json.dumps(contents).encode(), sharing._PURPOSE)
    with pytest.raises(ShareError):
        sharing.open_share(sharing._encode(sharing.SHARE_PREFIX, sealed), IDENTITY)


@given(fields=st.dictionaries(st.sampled_from([*FIELD_LIMITS, "id", "x"]), anything | st.text()))
def test_any_fields_inside_a_genuine_share(fields):
    sealed = IDENTITY.public.seal(json.dumps(fields).encode(), sharing._PURPOSE)
    try:
        opened = sharing.open_share(sharing._encode(sharing.SHARE_PREFIX, sealed), IDENTITY)
    except ShareError:
        return
    assert opened["site"]
    assert set(opened) <= set(SHARED_FIELDS)
    assert not any(re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", v) for v in opened.values())


@given(text=st.text(), body=st.binary(max_size=3000))
def test_random_text_as_a_share_or_address(text, body):
    for prefix, read in (
        (sharing.SHARE_PREFIX, lambda value: sharing.open_share(value, IDENTITY)),
        (sharing.ADDRESS_PREFIX, sharing.parse_address),
    ):
        for value in (text, prefix + text, sharing._encode(prefix, body)):
            with pytest.raises(ShareError):
                read(value)


@given(fields=st.fixed_dictionaries({name: st.text(max_size=50) for name in FIELD_LIMITS}))
def test_every_accepted_login_survives_saving_and_sharing(path, fields):
    try:
        entry = Entry.create(fields)
    except EntryError:
        return
    path.unlink(missing_ok=True)
    vault = Vault.create(path, PASSWORD, FAST)
    saved = vault.add(fields)
    assert Vault.unlock(path, PASSWORD).get(saved.id) == saved
    received = sharing.open_share(sharing.share_entry(entry, IDENTITY.public), IDENTITY)
    assert received == {name: getattr(entry, name) for name in SHARED_FIELDS}


@pytest.fixture(scope="module")
def web(tmp_path_factory):
    path = tmp_path_factory.mktemp("web") / "web.lvault"
    entry = Vault.create(path, PASSWORD, FAST).add(GITHUB)
    app = create_app(path)
    app.config["WTF_CSRF_ENABLED"] = False
    client = app.test_client()
    client.post("/login", data={"password": PASSWORD})
    routes = [
        (method, rule.rule)
        for rule in app.url_map.iter_rules()
        for method in sorted(rule.methods - {"HEAD", "OPTIONS"})
        if rule.rule.startswith("/api/")
    ]
    yield client, routes, entry.id
    app.extensions["vault_session"].lock()


OTHER_NAMES = ("length", "symbols", "address", "shared", "save", "current", "new")
NAMES = st.sampled_from([*FIELD_LIMITS, *OTHER_NAMES, "name", "new_name"])


@given(data=st.data())
def test_random_requests_never_crash_the_web_app(web, data):
    client, routes, entry_id = web
    method, route = data.draw(st.sampled_from(routes))
    identifier = data.draw(st.just(entry_id) | st.uuids().map(str))
    if method == "DELETE":
        identifier = "missing"  # keep the login that the other requests use
    body = copy.copy(data.draw(st.dictionaries(NAMES, anything) | anything))
    response = client.open(
        route.replace("<entry_id>", identifier),
        method=method,
        data=json.dumps(body),
        content_type="application/json",
    )
    assert response.status_code in (200, 201, 400, 409), response.text
