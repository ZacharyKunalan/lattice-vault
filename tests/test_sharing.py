import json

import pytest
from conftest import GITHUB

from latticevault import sharing
from latticevault.crypto import Identity
from latticevault.entries import Entry
from latticevault.errors import ShareError


@pytest.fixture(scope="module")
def alice():
    return Identity.generate()


@pytest.fixture(scope="module")
def bob():
    return Identity.generate()


def test_share_reaches_only_the_recipient(alice, bob):
    address = sharing.parse_address(sharing.address_of(bob.public))
    shared = sharing.share_entry(Entry.create(GITHUB), address)
    assert sharing.open_share(shared, bob) == GITHUB
    with pytest.raises(ShareError):
        sharing.open_share(shared, alice)


def test_folder_name_is_not_shared(bob):
    shared = sharing.share_entry(Entry.create({**GITHUB, "folder": "Secret project"}), bob.public)
    assert sharing.open_share(shared, bob) == GITHUB


def test_line_breaks_from_chat_apps_are_fine(bob):
    shared = sharing.share_entry(Entry.create(GITHUB), bob.public)
    wrapped = "\r\n".join(shared[i : i + 76] for i in range(0, len(shared), 76))
    assert sharing.open_share(f"  {wrapped}\n", bob) == GITHUB


def test_changed_share_is_rejected(bob):
    shared = sharing.share_entry(Entry.create(GITHUB), bob.public)
    for index in (len(sharing.SHARE_PREFIX) + 5, len(shared) // 2, len(shared) - 5):
        swap = "A" if shared[index] != "A" else "B"
        with pytest.raises(ShareError):
            sharing.open_share(shared[:index] + swap + shared[index + 1 :], bob)


def test_incomplete_or_mistyped_address_is_rejected(bob):
    address = sharing.address_of(bob.public)
    swap = "A" if address[500] != "A" else "B"
    for bad in ("", "hello", address[:-1], address[:500], address[:500] + swap + address[501:]):
        with pytest.raises(ShareError):
            sharing.parse_address(bad)


def test_size_does_not_reveal_password_length(bob):
    short = Entry.create({"site": "a", "password": "x"})
    longer = Entry.create({"site": "a", "password": "x" * 60})
    assert len(sharing.share_entry(short, bob.public)) == len(
        sharing.share_entry(longer, bob.public)
    )


@pytest.mark.parametrize(
    "payload",
    [b"nope", b"[]", b"{}", b'{"site": 1}', b'{"site": ""}', b'{"site": "a\\u001b[2J"}'],
)
def test_hostile_contents_are_rejected(bob, payload):
    text = sharing._encode(sharing.SHARE_PREFIX, bob.public.seal(payload, sharing._PURPOSE))
    with pytest.raises(ShareError):
        sharing.open_share(text, bob)


def test_unknown_fields_are_dropped(bob):
    payload = json.dumps({"site": "a", "id": "chosen-by-sender"}).encode()
    text = sharing._encode(sharing.SHARE_PREFIX, bob.public.seal(payload, sharing._PURPOSE))
    assert sharing.open_share(text, bob) == {"site": "a"}


def test_fingerprints_differ(alice, bob):
    assert sharing.fingerprint(alice.public) != sharing.fingerprint(bob.public)
    assert len(sharing.fingerprint(bob.public)) == 39
