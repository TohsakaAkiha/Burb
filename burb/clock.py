"""Local-clock helpers: time source, window epochs and window parsing.

The "clock" is intentionally injectable everywhere (``now`` arguments) so the
time-dependent behaviour can be tested deterministically and so a caller can
override the local clock (e.g. ``--now`` on the CLI).
"""

from __future__ import annotations

import time

# Recognised suffixes for human window strings like "30s", "5m", "1h", "1d".
_UNIT_SECONDS = {
    "s": 1,
    "m": 60,
    "h": 3600,
    "d": 86400,
}


def now() -> int:
    """Return the current local wall-clock time as integer unix seconds."""
    return int(time.time())


def resolve_now(value: int | None) -> int:
    """Return *value* if given, otherwise the current local time.

    Centralises the "caller may override the clock" pattern.
    """
    return now() if value is None else int(value)


def parse_window(text: str) -> int:
    """Parse a window string such as ``"30s"``, ``"5m"``, ``"1h"``, ``"1d"``.

    A bare integer is interpreted as seconds. Raises :class:`ValueError` on
    anything else.
    """
    text = text.strip().lower()
    if not text:
        raise ValueError("empty window")
    if text[-1] in _UNIT_SECONDS:
        number, unit = text[:-1], text[-1]
    else:
        number, unit = text, "s"
    try:
        amount = int(number)
    except ValueError as exc:
        raise ValueError(f"invalid window: {text!r}") from exc
    if amount <= 0:
        raise ValueError(f"window must be positive: {text!r}")
    return amount * _UNIT_SECONDS[unit]


def current_epoch(now_ts: int, window_seconds: int) -> int:
    """Return the window index (epoch) that *now_ts* falls into."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    return now_ts // window_seconds


def within_period(now_ts: int, not_before: int | None, not_after: int | None) -> bool:
    """Return whether *now_ts* lies inside the optional ``[not_before, not_after]``.

    ``None`` bounds are treated as open-ended. The interval is inclusive.
    """
    if not_before is not None and now_ts < not_before:
        return False
    if not_after is not None and now_ts > not_after:
        return False
    return True
