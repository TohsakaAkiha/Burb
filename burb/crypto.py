"""Cryptographic core: KDF, per-window keys, AEAD, and Part A encrypt/decrypt.

All primitives come from ``cryptography`` — Burb never rolls its own crypto.

* master key  : Scrypt(passphrase, salt)            — memory-hard, the real secret
* window key  : HKDF(master, info="...window..."+epoch)  — rotates per time window
* content     : AES-256-GCM, header authenticated as AAD
"""

from __future__ import annotations

import secrets
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import clock
from .format import (
    RotatingHeader,
    ScryptParams,
    pack_rotating,
    unpack_rotating,
)

NONCE_LEN = 12
SALT_LEN = 16
KEY_LEN = 32  # AES-256

_WINDOW_INFO = b"burb-window-v1"
_KEK_INFO = b"burb-cred-kek-v1"


class EncryptionError(Exception):
    """Raised when encryption inputs are invalid."""


class DecryptionError(Exception):
    """Raised when decryption fails (wrong passphrase, expired, or tampered).

    Deliberately does *not* distinguish the cause, to avoid leaking whether a
    failure was a bad passphrase versus an out-of-window clock.
    """


# --------------------------------------------------------------------------
# Key derivation
# --------------------------------------------------------------------------
def derive_master_key(passphrase: bytes, salt: bytes, params: ScryptParams) -> bytes:
    """Derive the master key from a passphrase via Scrypt."""
    kdf = Scrypt(salt=salt, length=KEY_LEN, n=params.n, r=params.r, p=params.p)
    return kdf.derive(passphrase)


def _hkdf(master_key: bytes, info: bytes) -> bytes:
    kdf = HKDF(algorithm=SHA256(), length=KEY_LEN, salt=None, info=info)
    return kdf.derive(master_key)


def derive_window_key(master_key: bytes, epoch: int) -> bytes:
    """Derive the rotating key for a given time-window epoch."""
    return _hkdf(master_key, _WINDOW_INFO + struct.pack(">q", epoch))


def derive_kek(master_key: bytes, policy_aad: bytes) -> bytes:
    """Derive the key-encryption-key that wraps a credential's content key."""
    return _hkdf(master_key, _KEK_INFO + policy_aad)


def _normalise_passphrase(passphrase) -> bytes:
    if isinstance(passphrase, str):
        return passphrase.encode("utf-8")
    return passphrase


# --------------------------------------------------------------------------
# Part A: time-window rotating encryption
# --------------------------------------------------------------------------
def encrypt(
    plaintext: bytes,
    passphrase,
    *,
    window_seconds: int = 3600,
    max_age_windows: int = 24,
    drift_windows: int = 1,
    now: int | None = None,
    params: ScryptParams | None = None,
) -> bytes:
    """Encrypt *plaintext* with the current time-window key.

    The ciphertext can be decrypted while the decryptor's local clock stays
    within ``max_age_windows`` (plus ``drift_windows`` of skew) of the window
    it was created in; afterwards the window key is no longer reachable.
    """
    if window_seconds <= 0:
        raise EncryptionError("window_seconds must be positive")
    params = params or ScryptParams()
    now_ts = clock.resolve_now(now)
    salt = secrets.token_bytes(SALT_LEN)
    nonce = secrets.token_bytes(NONCE_LEN)

    master_key = derive_master_key(_normalise_passphrase(passphrase), salt, params)
    epoch = clock.current_epoch(now_ts, window_seconds)
    window_key = derive_window_key(master_key, epoch)

    header = RotatingHeader(
        params=params,
        salt=salt,
        window_seconds=window_seconds,
        max_age_windows=max_age_windows,
        drift_windows=drift_windows,
        nonce=nonce,
    )
    ciphertext = AESGCM(window_key).encrypt(nonce, plaintext, header.pack())
    return pack_rotating(header, ciphertext)


def decrypt(blob: bytes, passphrase, *, now: int | None = None) -> bytes:
    """Decrypt a Part A blob using the decryptor's local clock.

    Tries every candidate window in ``[C - max_age - drift, C + drift]`` and
    succeeds on the first whose key authenticates. Raises
    :class:`DecryptionError` if none do (wrong passphrase, expired, tampered).
    """
    header, header_bytes, ciphertext = unpack_rotating(blob)
    now_ts = clock.resolve_now(now)
    master_key = derive_master_key(
        _normalise_passphrase(passphrase), header.salt, header.params
    )
    current = clock.current_epoch(now_ts, header.window_seconds)
    aead = AESGCM
    low = current - header.max_age_windows - header.drift_windows
    high = current + header.drift_windows
    for epoch in range(high, low - 1, -1):
        window_key = derive_window_key(master_key, epoch)
        try:
            return aead(window_key).decrypt(header.nonce, ciphertext, header_bytes)
        except InvalidTag:
            continue
    raise DecryptionError("cannot decrypt: wrong passphrase, expired, or tampered")


# --------------------------------------------------------------------------
# Part B helpers: wrap / unwrap a content key under the policy-bound KEK
# --------------------------------------------------------------------------
def wrap_content_key(
    content_key: bytes, kek: bytes, nonce: bytes, aad: bytes
) -> bytes:
    """Encrypt the random content key under the policy-derived KEK."""
    return AESGCM(kek).encrypt(nonce, content_key, aad)


def unwrap_content_key(
    wrapped: bytes, kek: bytes, nonce: bytes, aad: bytes
) -> bytes:
    """Inverse of :func:`wrap_content_key`; raises :class:`DecryptionError`."""
    try:
        return AESGCM(kek).decrypt(nonce, wrapped, aad)
    except InvalidTag as exc:
        raise DecryptionError("cannot unwrap content key") from exc
