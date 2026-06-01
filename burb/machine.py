"""Machine fingerprint providers for TOFU machine binding.

The fingerprint aggregates a few stable host identifiers and hashes them. It
is *not* a secret and is **spoofable in software** — it raises the bar against
casual cross-machine copying, nothing more. Strong binding requires a TPM
(reserved via :mod:`burb.backend`).

The provider is a simple callable so tests can inject a deterministic value.
"""

from __future__ import annotations

import hashlib
import os
import platform
import sys
import uuid
from typing import Callable, List

MachineFingerprintProvider = Callable[[], bytes]

_DOMAIN = b"burb-machine-v1"


def _read_first(paths: List[str]) -> str | None:
    for path in paths:
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                value = fh.read().strip()
            if value:
                return value
        except OSError:
            continue
    return None


def _raw_identifiers() -> List[str]:
    """Collect stable-ish per-host identifiers (best effort, platform aware)."""
    ids: List[str] = []

    # OS machine id (Linux/systemd; many distros expose one of these).
    machine_id = _read_first(["/etc/machine-id", "/var/lib/dbus/machine-id"])
    if machine_id:
        ids.append("machine-id:" + machine_id)

    # Windows MachineGuid via registry, macOS IOPlatformUUID — best effort.
    if sys.platform == "win32":
        guid = _windows_machine_guid()
        if guid:
            ids.append("win-guid:" + guid)
    elif sys.platform == "darwin":
        uuid_val = _macos_platform_uuid()
        if uuid_val:
            ids.append("mac-uuid:" + uuid_val)

    # MAC address (uuid.getnode); skip if it returned a random multicast value.
    node = uuid.getnode()
    if not (node >> 40) & 0x1:  # locally-administered/multicast bit unset -> real MAC
        ids.append(f"mac:{node:012x}")

    ids.append("node:" + platform.node())
    return [i for i in ids if i and not i.endswith(":")]


def _windows_machine_guid() -> str | None:  # pragma: no cover - platform specific
    try:
        import winreg  # type: ignore

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography"
        ) as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
            return str(value)
    except Exception:
        return None


def _macos_platform_uuid() -> str | None:  # pragma: no cover - platform specific
    try:
        import subprocess

        out = subprocess.check_output(
            ["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"], text=True
        )
        for line in out.splitlines():
            if "IOPlatformUUID" in line:
                return line.split("=", 1)[1].strip().strip('"')
    except Exception:
        return None
    return None


def default_fingerprint() -> bytes:
    """Return a 32-byte fingerprint hash for the current machine.

    Falls back to a stable hostname-only hash if nothing better is available
    so binding still functions (with weaker uniqueness) on minimal hosts.
    An explicit override via ``BURB_MACHINE_ID`` takes precedence (useful for
    containers/testing).
    """
    override = os.environ.get("BURB_MACHINE_ID")
    if override:
        ids = ["override:" + override]
    else:
        ids = _raw_identifiers() or ["fallback:" + platform.node()]
    digest = hashlib.sha256(_DOMAIN + b"\x00".join(i.encode() for i in ids))
    return digest.digest()
