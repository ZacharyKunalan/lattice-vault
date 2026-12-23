import pytest

from latticevault import crypto
from latticevault.crypto import DecryptionError, Identity, KdfParams, PublicKey


def test_encrypt_round_trip_and_fresh_nonce():
    key = crypto.random_bytes(32)
    first = crypto.encrypt(key, b"hello", b"context")
    second = crypto.encrypt(key, b"hello", b"context")
    assert first != second
    assert crypto.decrypt(key, *first, b"context") == b"hello"


def test_decrypt_rejects_wrong_key_context_and_data():
    key = crypto.random_bytes(32)
    nonce, ciphertext = crypto.encrypt(key, b"hello", b"context")
    changed = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    for args in (
        (crypto.random_bytes(32), nonce, ciphertext, b"context"),
        (key, nonce, ciphertext, b"other"),
        (key, nonce, changed, b"context"),
    ):
        with pytest.raises(DecryptionError):
            crypto.decrypt(*args)


def test_identity_survives_storage():
    identity = Identity.generate()
    restored = Identity.from_bytes(identity.to_bytes())
    assert restored.public.raw == identity.public.raw
    assert restored.open(identity.public.seal(b"hi", b"p"), b"p") == b"hi"


def test_hybrid_needs_both_keys():
    """Knowing only the ML-KEM half, or only the X25519 half, must not be enough."""
    real, other = Identity.generate(), Identity.generate()
    sealed = real.public.seal(b"hi", b"p")
    split = crypto.MLKEM_SEED_SIZE
    only_mlkem = Identity.from_bytes(real.to_bytes()[:split] + other.to_bytes()[split:])
    only_x25519 = Identity.from_bytes(other.to_bytes()[:split] + real.to_bytes()[split:])
    for attacker in (only_mlkem, only_x25519):
        with pytest.raises(DecryptionError):
            attacker.open(sealed, b"p")


def test_sealed_data_is_tied_to_its_purpose():
    identity = Identity.generate()
    with pytest.raises(DecryptionError):
        identity.open(identity.public.seal(b"hi", b"share"), b"vault")


@pytest.mark.parametrize("sealed", [b"", b"short", b"x" * 5000])
def test_open_rejects_garbage(sealed):
    with pytest.raises(DecryptionError):
        Identity.generate().open(sealed, b"p")


def test_public_key_rejects_wrong_length():
    with pytest.raises(ValueError):
        PublicKey(b"x" * 10)


@pytest.mark.parametrize("bad", [0, -1, 10**9, "3", 1.5, None])
def test_kdf_params_have_limits(bad):
    for name in ("time_cost", "memory_kib", "parallelism"):
        with pytest.raises(ValueError):
            KdfParams(**{name: bad})


def test_password_works_however_accents_are_stored():
    salt, params = b"s" * 16, KdfParams(1, 64, 1)
    composed, decomposed = "caf\u00e9", "cafe\u0301"
    assert crypto.derive_master_key(composed, salt, params) == crypto.derive_master_key(
        decomposed, salt, params
    )
