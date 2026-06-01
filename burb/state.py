"""Local state store for TOFU machine binding and single-use consumption.

State lives in a JSON file under the platform data directory and is written
atomically. It is per-credential, keyed by ``credential_id`` (hex).

**Honest boundary:** this file is fully under the user's control. Deleting it,
or restoring a pre-use backup / VM snapshot, resets the single-use counter and
the machine binding. Software single-use is therefore best-effort; rollback
resistance needs a hardware monotonic counter (reserved in :mod:`burb.backend`).
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict


def default_state_path() -> Path:
    """Return the per-user state file path, honouring an env override."""
    override = os.environ.get("BURB_STATE_FILE")
    if override:
        return Path(override)
    if os.name == "nt":  # pragma: no cover - platform specific
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "burb" / "state.json"


@dataclass
class CredentialRecord:
    bound_fingerprint: str | None = None  # hex of bound machine fingerprint
    used_count: int = 0
    first_seen: float = 0.0

    def to_json(self) -> dict:
        return {
            "bound_fingerprint": self.bound_fingerprint,
            "used_count": self.used_count,
            "first_seen": self.first_seen,
        }

    @classmethod
    def from_json(cls, data: dict) -> "CredentialRecord":
        return cls(
            bound_fingerprint=data.get("bound_fingerprint"),
            used_count=int(data.get("used_count", 0)),
            first_seen=float(data.get("first_seen", 0.0)),
        )


class StateStore:
    """JSON-backed credential state with atomic writes."""

    def __init__(self, path: Path | None = None):
        self.path = path or default_state_path()
        self._records: Dict[str, CredentialRecord] = {}
        self._load()

    def _load(self) -> None:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._records = {}
            return
        self._records = {
            cid: CredentialRecord.from_json(rec)
            for cid, rec in raw.get("credentials", {}).items()
        }

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "credentials": {
                cid: rec.to_json() for cid, rec in self._records.items()
            },
        }
        data = json.dumps(payload, indent=2)
        # Atomic write: temp file in the same dir, then replace.
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(data)
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def get(self, credential_id_hex: str) -> CredentialRecord:
        return self._records.get(credential_id_hex, CredentialRecord())

    def record_use(
        self, credential_id_hex: str, fingerprint_hex: str
    ) -> CredentialRecord:
        """Mark a successful open: bind on first use and bump the counter."""
        rec = self._records.get(credential_id_hex)
        if rec is None:
            rec = CredentialRecord(first_seen=time.time())
        if rec.bound_fingerprint is None:
            rec.bound_fingerprint = fingerprint_hex
        rec.used_count += 1
        self._records[credential_id_hex] = rec
        self._save()
        return rec
