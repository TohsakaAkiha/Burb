"""Burb — offline, local-clock based encryption.

Two layers:

* Part A (:mod:`burb.crypto`): time-window *rotating-key* encryption. A
  passphrase plus the local clock derive a per-window key; ciphertext
  "expires" once the local clock leaves the validity span because the key
  can no longer be derived.

* Part B (:mod:`burb.backend`): constrained credential *issuance* — hand
  someone a credential that is only usable inside a time window, only once
  per machine, and (via trust-on-first-use) only on the machine that first
  opened it.

Security boundary (read :mod:`burb` docs / README): all guarantees rest on
the passphrase via a memory-hard KDF. The clock, machine fingerprint and
single-use state are *not* secrets — in pure software they are best-effort
("keeps honest people honest") and can be bypassed by an attacker who fully
controls the machine. Strong enforcement needs trusted hardware (TPM) or an
online server; a ``KeyBackend`` interface is reserved for the former.
"""

from .crypto import (
    DecryptionError,
    EncryptionError,
    encrypt,
    decrypt,
)
from .policy import Policy, BindMode

__all__ = [
    "DecryptionError",
    "EncryptionError",
    "encrypt",
    "decrypt",
    "Policy",
    "BindMode",
]

__version__ = "0.1.0"
