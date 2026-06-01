"""Binary container formats for Burb.

Two containers share the same KDF prefix:

* :class:`RotatingHeader` — Part A time-window rotating-key blobs (``BURB``).
* :class:`CredentialHeader` — Part B constrained credentials (``BURBCRED``).

Headers are serialised big-endian and used in full as AEAD AAD, so every
parameter (KDF cost, window settings, policy) is authenticated.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from .policy import Policy, POLICY_SIZE

ROTATING_MAGIC = b"BURB"
CREDENTIAL_MAGIC = b"BURBCRED"
VERSION = 1
KDF_SCRYPT = 1


@dataclass(frozen=True)
class ScryptParams:
    """Scrypt cost parameters (n is stored as log2 to fit one byte)."""

    log2_n: int = 14
    r: int = 8
    p: int = 1

    @property
    def n(self) -> int:
        return 1 << self.log2_n


class FormatError(ValueError):
    """Raised when a container cannot be parsed."""


# --- shared KDF prefix: kdf_id(1) log2_n(1) r(4) p(4) salt_len(1) + salt ---
_KDF_HEAD = struct.Struct(">BBIIB")


def _pack_kdf(params: ScryptParams, salt: bytes) -> bytes:
    return _KDF_HEAD.pack(KDF_SCRYPT, params.log2_n, params.r, params.p, len(salt)) + salt


def _unpack_kdf(data: bytes, offset: int) -> tuple[ScryptParams, bytes, int]:
    kdf_id, log2_n, r, p, salt_len = _KDF_HEAD.unpack_from(data, offset)
    if kdf_id != KDF_SCRYPT:
        raise FormatError(f"unsupported kdf_id {kdf_id}")
    offset += _KDF_HEAD.size
    salt = data[offset:offset + salt_len]
    if len(salt) != salt_len:
        raise FormatError("truncated salt")
    return ScryptParams(log2_n, r, p), salt, offset + salt_len


# --------------------------------------------------------------------------
# Part A: rotating-key blob
# --------------------------------------------------------------------------
# after KDF prefix: window_seconds(8) max_age_windows(4) drift_windows(4) nonce(12)
_ROT_TAIL = struct.Struct(">QII12s")


@dataclass(frozen=True)
class RotatingHeader:
    params: ScryptParams
    salt: bytes
    window_seconds: int
    max_age_windows: int
    drift_windows: int
    nonce: bytes

    def pack(self) -> bytes:
        return (
            ROTATING_MAGIC
            + bytes([VERSION])
            + _pack_kdf(self.params, self.salt)
            + _ROT_TAIL.pack(
                self.window_seconds,
                self.max_age_windows,
                self.drift_windows,
                self.nonce,
            )
        )


def pack_rotating(header: RotatingHeader, ciphertext: bytes) -> bytes:
    return header.pack() + ciphertext


def unpack_rotating(blob: bytes) -> tuple[RotatingHeader, bytes, bytes]:
    """Return ``(header, header_bytes, ciphertext)``.

    ``header_bytes`` is the exact AAD that was authenticated on encrypt.
    """
    if blob[:4] != ROTATING_MAGIC:
        raise FormatError("not a Burb rotating blob")
    if blob[4] != VERSION:
        raise FormatError(f"unsupported version {blob[4]}")
    params, salt, offset = _unpack_kdf(blob, 5)
    window_seconds, max_age, drift, nonce = _ROT_TAIL.unpack_from(blob, offset)
    offset += _ROT_TAIL.size
    header = RotatingHeader(params, salt, window_seconds, max_age, drift, nonce)
    return header, blob[:offset], blob[offset:]


# --------------------------------------------------------------------------
# Part B: credential
# --------------------------------------------------------------------------
# after KDF prefix: policy block, then wrap_nonce(12) wrapped_key(48) content_nonce(12)
WRAPPED_KEY_SIZE = 32 + 16  # AES-256 key + GCM tag
_CRED_TAIL = struct.Struct(">12s48s12s")


@dataclass(frozen=True)
class CredentialHeader:
    params: ScryptParams
    salt: bytes
    policy: Policy
    wrap_nonce: bytes
    wrapped_key: bytes
    content_nonce: bytes

    def pack(self) -> bytes:
        return (
            CREDENTIAL_MAGIC
            + bytes([VERSION])
            + _pack_kdf(self.params, self.salt)
            + self.policy.pack()
            + _CRED_TAIL.pack(self.wrap_nonce, self.wrapped_key, self.content_nonce)
        )


def pack_credential(header: CredentialHeader, content_ct: bytes) -> bytes:
    return header.pack() + content_ct


def unpack_credential(blob: bytes) -> tuple[CredentialHeader, bytes, bytes]:
    """Return ``(header, header_bytes, content_ciphertext)``."""
    magic = blob[:8]
    if magic != CREDENTIAL_MAGIC:
        raise FormatError("not a Burb credential")
    if blob[8] != VERSION:
        raise FormatError(f"unsupported version {blob[8]}")
    params, salt, offset = _unpack_kdf(blob, 9)
    policy = Policy.unpack(blob[offset:offset + POLICY_SIZE])
    offset += POLICY_SIZE
    wrap_nonce, wrapped_key, content_nonce = _CRED_TAIL.unpack_from(blob, offset)
    offset += _CRED_TAIL.size
    header = CredentialHeader(
        params, salt, policy, wrap_nonce, wrapped_key, content_nonce
    )
    return header, blob[:offset], blob[offset:]


def policy_aad(salt: bytes, policy: Policy) -> bytes:
    """Bytes mixed into the KEK derivation / wrap AAD for a credential.

    Binds the wrapped content key to the salt and the full policy.
    """
    return salt + policy.pack()
