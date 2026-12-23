import time

import pyperclip
import pytest

from latticevault import clipboard
from latticevault.errors import VaultError
from latticevault.generator import SYMBOLS, generate_password


def test_generated_passwords():
    for _ in range(50):
        password = generate_password(8)
        assert len(password) == 8
        assert any(c in SYMBOLS for c in password)
        assert any(c.isdigit() for c in password)
        assert any(c.isupper() for c in password)
        assert any(c.islower() for c in password)
    assert generate_password(40, symbols=False).isalnum()
    assert generate_password() != generate_password()


@pytest.mark.parametrize("length", [0, 7, 129])
def test_generator_limits(length):
    with pytest.raises(VaultError):
        generate_password(length)


@pytest.fixture
def fake_clipboard(monkeypatch):
    box = {"text": "before"}
    monkeypatch.setattr(pyperclip, "copy", lambda text: box.update(text=text))
    monkeypatch.setattr(pyperclip, "paste", lambda: box["text"])
    return box


def test_clipboard_clears_only_our_password(fake_clipboard):
    assert clipboard.copy("secret")
    clipboard.clear_if_still("secret")
    assert fake_clipboard["text"] == ""
    clipboard.copy("secret")
    fake_clipboard["text"] = "something else"
    clipboard.clear_if_still("secret")
    assert fake_clipboard["text"] == "something else"


def test_clipboard_clears_on_a_timer_and_when_the_program_stops(fake_clipboard):
    clipboard.copy_then_clear("first", seconds=60)
    clipboard.copy_then_clear("second", seconds=0.05)
    deadline = time.monotonic() + 5
    while fake_clipboard["text"] and time.monotonic() < deadline:
        time.sleep(0.02)
    assert fake_clipboard["text"] == ""

    clipboard.copy_then_clear("third", seconds=60)
    clipboard.clear_now()
    assert fake_clipboard["text"] == ""
