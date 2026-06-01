"""Credential backends: issue and open constrained ``.burb`` credentials.

:class:`KeyBackend` is the seam reserved for stronger enforcement. The shipped
:class:`SoftwareBackend` enforces policy with a passphrase-derived KEK plus a
local state store (best-effort, "keeps honest people honest"). :class:`TpmBackend`
is an explicit stub documenting how hardware sealing would slot in.
"""

from __future__ import annotations

import secrets
from abc import ABC, abstractmethod

from . import clock, crypto
from .format import (
    CredentialHeader,
    ScryptParams,
    pack_credential,
    policy_aad,
    unpack_credential,
)
from .machine import MachineFingerprintProvider, default_fingerprint
from .policy import BindMode, Policy
from .state import StateStore


class PolicyError(Exception):
    """Raised when an open is refused by policy (time / single-use / machine).

    Distinct from :class:`burb.crypto.DecryptionError`: the policy fields are
    public (stored in the header), so a clear message leaks nothing secret and
    helps a legitimate user understand the refusal.
    """


class KeyBackend(ABC):
    """Pluggable backend that seals/opens a credential's content key."""

    @abstractmethod
    def issue(self, plaintext: bytes, passphrase, policy: Policy, **kw) -> bytes:
        ...

    @abstractmethod
    def open(self, blob: bytes, passphrase, **kw) -> bytes:
        ...


class SoftwareBackend(KeyBackend):
    """Pure-software backend: passphrase KDF + local state store."""

    def __init__(
        self,
        *,
        state_store: StateStore | None = None,
        fingerprint: MachineFingerprintProvider = default_fingerprint,
    ):
        self._state = state_store
        self._fingerprint = fingerprint

    def _store(self) -> StateStore:
        if self._state is None:
            self._state = StateStore()
        return self._state

    # -- issue --------------------------------------------------------------
    def issue(
        self,
        plaintext: bytes,
        passphrase,
        policy: Policy,
        *,
        now: int | None = None,
        params: ScryptParams | None = None,
    ) -> bytes:
        """Create a constrained credential bundle for *plaintext*."""
        if policy.bind_mode == BindMode.TPM:
            raise NotImplementedError(
                "TPM binding is reserved; use bind_mode=tofu/none in software mode"
            )
        params = params or ScryptParams()
        salt = secrets.token_bytes(crypto.SALT_LEN)
        wrap_nonce = secrets.token_bytes(crypto.NONCE_LEN)
        content_nonce = secrets.token_bytes(crypto.NONCE_LEN)
        content_key = secrets.token_bytes(crypto.KEY_LEN)

        passbytes = crypto._normalise_passphrase(passphrase)
        master_key = crypto.derive_master_key(passbytes, salt, params)
        aad = policy_aad(salt, policy)
        kek = crypto.derive_kek(master_key, aad)
        wrapped_key = crypto.wrap_content_key(content_key, kek, wrap_nonce, aad)

        header = CredentialHeader(
            params=params,
            salt=salt,
            policy=policy,
            wrap_nonce=wrap_nonce,
            wrapped_key=wrapped_key,
            content_nonce=content_nonce,
        )
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        content_ct = AESGCM(content_key).encrypt(
            content_nonce, plaintext, header.pack()
        )
        return pack_credential(header, content_ct)

    # -- open ---------------------------------------------------------------
    def open(self, blob: bytes, passphrase, *, now: int | None = None) -> bytes:
        """Open a credential, enforcing its policy against the local machine."""
        header, header_bytes, content_ct = unpack_credential(blob)
        policy = header.policy
        now_ts = clock.resolve_now(now)
        cid = policy.credential_id_hex

        needs_state = policy.single_use or policy.bind_mode == BindMode.TOFU
        record = self._store().get(cid) if needs_state else None

        # 1) Time window (public field; clear message).
        if not clock.within_period(now_ts, policy.not_before, policy.not_after):
            raise PolicyError("credential is outside its valid time period")

        # 2) Machine binding (TOFU): reject if already bound to another machine.
        current_fp = None
        if policy.bind_mode == BindMode.TOFU:
            current_fp = self._fingerprint().hex()
            if record.bound_fingerprint and record.bound_fingerprint != current_fp:
                raise PolicyError("credential is bound to a different machine")

        # 3) Single use.
        if policy.single_use and record and record.used_count >= 1:
            raise PolicyError("credential has already been used")

        # 4) Crypto: derive KEK, unwrap content key, decrypt content.
        passbytes = crypto._normalise_passphrase(passphrase)
        master_key = crypto.derive_master_key(passbytes, header.salt, header.params)
        aad = policy_aad(header.salt, policy)
        kek = crypto.derive_kek(master_key, aad)
        content_key = crypto.unwrap_content_key(
            header.wrapped_key, kek, header.wrap_nonce, aad
        )
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        try:
            plaintext = AESGCM(content_key).decrypt(
                header.content_nonce, content_ct, header_bytes
            )
        except InvalidTag as exc:
            raise crypto.DecryptionError("content authentication failed") from exc

        # 5) Commit state only after a successful open.
        if needs_state:
            if current_fp is None:
                current_fp = self._fingerprint().hex()
            self._store().record_use(cid, current_fp)
        return plaintext


class TpmBackend(KeyBackend):  # pragma: no cover - reserved interface
    """Reserved hardware backend (not implemented).

    A real implementation would seal ``content_key`` to the TPM (non-exportable,
    bound to PCRs for machine identity) and consume a monotonic counter for
    rollback-resistant single-use — the two properties software cannot provide.
    """

    def issue(self, plaintext: bytes, passphrase, policy: Policy, **kw) -> bytes:
        raise NotImplementedError("TpmBackend is reserved for a future release")

    def open(self, blob: bytes, passphrase, **kw) -> bytes:
        raise NotImplementedError("TpmBackend is reserved for a future release")
