"""Credential policy: the constraints baked into an issued ``.burb`` file.

The policy is serialised into the credential header and fed into the key
derivation as ``info`` (and authenticated as AEAD AAD), so tampering with any
field makes the credential undecryptable rather than merely "ignored".
"""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass
from enum import IntEnum


class BindMode(IntEnum):
    """How a credential is tied to a machine."""

    NONE = 0  # no machine binding
    TOFU = 1  # trust-on-first-use: binds to the first machine that opens it
    TPM = 2   # reserved: hardware-sealed binding (not implemented in software)


# Policy flag bits (packed into a single byte).
_FLAG_HAS_NOT_BEFORE = 1 << 0
_FLAG_HAS_NOT_AFTER = 1 << 1
_FLAG_SINGLE_USE = 1 << 2

# flags(1) bind_mode(1) not_before(int64) not_after(int64) credential_id(16)
_POLICY_STRUCT = struct.Struct(">BBqq16s")
POLICY_SIZE = _POLICY_STRUCT.size


@dataclass(frozen=True)
class Policy:
    """Constraints attached to an issued credential.

    ``not_before`` / ``not_after`` are unix seconds (``None`` = open-ended).
    """

    credential_id: bytes  # 16 raw bytes
    not_before: int | None = None
    not_after: int | None = None
    single_use: bool = False
    bind_mode: BindMode = BindMode.TOFU

    @staticmethod
    def new(
        not_before: int | None = None,
        not_after: int | None = None,
        single_use: bool = False,
        bind_mode: BindMode = BindMode.TOFU,
    ) -> "Policy":
        """Create a policy with a fresh random credential id."""
        return Policy(
            credential_id=uuid.uuid4().bytes,
            not_before=not_before,
            not_after=not_after,
            single_use=single_use,
            bind_mode=bind_mode,
        )

    @property
    def credential_id_hex(self) -> str:
        return self.credential_id.hex()

    def pack(self) -> bytes:
        """Serialise to a fixed-size byte block."""
        if len(self.credential_id) != 16:
            raise ValueError("credential_id must be 16 bytes")
        flags = 0
        if self.not_before is not None:
            flags |= _FLAG_HAS_NOT_BEFORE
        if self.not_after is not None:
            flags |= _FLAG_HAS_NOT_AFTER
        if self.single_use:
            flags |= _FLAG_SINGLE_USE
        return _POLICY_STRUCT.pack(
            flags,
            int(self.bind_mode),
            self.not_before or 0,
            self.not_after or 0,
            self.credential_id,
        )

    @classmethod
    def unpack(cls, data: bytes) -> "Policy":
        """Inverse of :meth:`pack`."""
        flags, bind_mode, not_before, not_after, cred_id = _POLICY_STRUCT.unpack(
            data[:POLICY_SIZE]
        )
        return cls(
            credential_id=cred_id,
            not_before=not_before if flags & _FLAG_HAS_NOT_BEFORE else None,
            not_after=not_after if flags & _FLAG_HAS_NOT_AFTER else None,
            single_use=bool(flags & _FLAG_SINGLE_USE),
            bind_mode=BindMode(bind_mode),
        )

    def describe(self) -> str:
        """Human-readable one-block summary (used by ``burb inspect``)."""
        import datetime as _dt

        def _fmt(ts: int | None) -> str:
            if ts is None:
                return "—"
            return _dt.datetime.fromtimestamp(ts).isoformat()

        return (
            f"credential_id : {self.credential_id_hex}\n"
            f"not_before    : {_fmt(self.not_before)}\n"
            f"not_after     : {_fmt(self.not_after)}\n"
            f"single_use    : {self.single_use}\n"
            f"bind_mode     : {self.bind_mode.name.lower()}"
        )
