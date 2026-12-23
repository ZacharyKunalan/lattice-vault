"""All cryptography lives in this one file, so it is easy to review.

Nothing here is home-made. Each function is a thin wrapper around a standard
algorithm from ``cryptography`` or ``argon2-cffi``:

* Argon2id        master password -> key (slow on purpose)
* AES-256-GCM     encrypts data and detects tampering
* HKDF-SHA256     derives separate keys for separate jobs
* HPKE            encrypts to a public key. We use its hybrid mode, which
                  combines ML-KEM-768 (post-quantum) with X25519 (classical).
"""

from __future__ import annotations

import os
import unicodedata
from dataclasses import dataclass

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_SIZE = 32  # 256 bits
NONCE_SIZE = 12  # the standard size for AES-GCM
SALT_SIZE = 16

MLKEM_SEED_SIZE = 64
MLKEM_PUBLIC_SIZE = 1184
X25519_SIZE = 32
PUBLIC_KEY_SIZE = MLKEM_PUBLIC_SIZE + X25519_SIZE

_SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


class DecryptionError(Exception):
    """The key is wrong or the data was changed."""


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost settings.

    The defaults are the second recommended option in RFC 9106: 64 MiB of
    memory, 3 passes, 4 lanes.
    """

    time_cost: int = 3
    memory_kib: int = 64 * 1024
    parallelism: int = 4

    def __post_init__(self) -> None:
        # These numbers are read from the vault file before we know that the file
        # is genuine. Without upper limits, a tampered file could ask for terabytes
        # of memory and freeze the computer.
        limits = (
            (self.time_cost, 20),
            (self.memory_kib, 1024 * 1024),
            (self.parallelism, 16),
        )
        for value, maximum in limits:
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("Argon2id settings are out of range")


def random_bytes(size: int) -> bytes:
    """Random bytes from the operating system's secure generator."""
    return os.urandom(size)


def derive_master_key(password: str, salt: bytes, params: KdfParams) -> bytes:
    """Turn the master password into a 256-bit key with Argon2id."""
    # The same accented letter can be stored in two ways. Normalising means the
    # password works no matter which keyboard or system typed it.
    secret = unicodedata.normalize("NFC", password).encode("utf-8")
    try:
        return hash_secret_raw(
            secret=secret,
            salt=salt,
            time_cost=params.time_cost,
            memory_cost=params.memory_kib,
            parallelism=params.parallelism,
            hash_len=KEY_SIZE,
            type=Type.ID,
        )
    except HashingError as exc:
        raise ValueError("Argon2id settings are not usable") from exc


def derive_subkey(key_material: bytes, purpose: bytes) -> bytes:
    """Derive an independent key for one purpose, so no key does two jobs."""
    return HKDF(algorithm=hashes.SHA256(), length=KEY_SIZE, salt=None, info=purpose).derive(
        key_material
    )


def encrypt(key: bytes, plaintext: bytes, context: bytes) -> tuple[bytes, bytes]:
    """Encrypt with AES-256-GCM. Returns ``(nonce, ciphertext)``.

    ``context`` is not encrypted, but decryption fails if it changes.
    """
    nonce = random_bytes(NONCE_SIZE)
    return nonce, AESGCM(key).encrypt(nonce, plaintext, context)


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, context: bytes) -> bytes:
    """Reverse :func:`encrypt`, or raise :class:`DecryptionError`."""
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, context)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError from exc


class PublicKey:
    """The shareable half of an :class:`Identity`."""

    def __init__(self, raw: bytes) -> None:
        if len(raw) != PUBLIC_KEY_SIZE:
            raise ValueError("public key has the wrong length")
        self.raw = raw
        self._key = hpke.MLKEM768X25519PublicKey(
            MLKEM768PublicKey.from_public_bytes(raw[:MLKEM_PUBLIC_SIZE]),
            X25519PublicKey.from_public_bytes(raw[MLKEM_PUBLIC_SIZE:]),
        )

    def seal(self, plaintext: bytes, purpose: bytes) -> bytes:
        """Encrypt so that only the matching :class:`Identity` can read it."""
        return _SUITE.encrypt(plaintext, self._key, info=purpose)


class Identity:
    """A hybrid key pair: ML-KEM-768 and X25519 side by side.

    An attacker has to break *both* to read something sealed to it.
    """

    def __init__(self, mlkem: MLKEM768PrivateKey, x25519: X25519PrivateKey) -> None:
        self._mlkem = mlkem
        self._x25519 = x25519
        self._key = hpke.MLKEM768X25519PrivateKey(mlkem, x25519)
        self.public = PublicKey(
            mlkem.public_key().public_bytes_raw() + x25519.public_key().public_bytes_raw()
        )

    @classmethod
    def generate(cls) -> Identity:
        return cls(MLKEM768PrivateKey.generate(), X25519PrivateKey.generate())

    @classmethod
    def from_bytes(cls, raw: bytes) -> Identity:
        if len(raw) != MLKEM_SEED_SIZE + X25519_SIZE:
            raise ValueError("private key has the wrong length")
        return cls(
            MLKEM768PrivateKey.from_seed_bytes(raw[:MLKEM_SEED_SIZE]),
            X25519PrivateKey.from_private_bytes(raw[MLKEM_SEED_SIZE:]),
        )

    def to_bytes(self) -> bytes:
        """The secret key. Only ever store this encrypted."""
        return self._mlkem.private_bytes_raw() + self._x25519.private_bytes_raw()

    def open(self, sealed: bytes, purpose: bytes) -> bytes:
        """Reverse :meth:`PublicKey.seal`, or raise :class:`DecryptionError`."""
        try:
            return _SUITE.decrypt(sealed, self._key, info=purpose)
        except (InvalidTag, ValueError) as exc:
            raise DecryptionError from exc
