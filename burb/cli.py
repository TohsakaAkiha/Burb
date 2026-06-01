"""Command-line interface for Burb.

    burb encrypt -i FILE -o FILE [--window 1h] [--valid 24] [--drift 1]
    burb decrypt -i FILE -o FILE
    burb issue   -i FILE -o FILE [--not-before T] [--not-after T] [--single-use] [--bind tofu]
    burb open    -i FILE -o FILE [--shred]
    burb inspect -i FILE

``--now`` (unix seconds) overrides the local clock anywhere it appears and is
intended for scripting and tests. ``BURB_PASSPHRASE`` overrides the prompt.
"""

from __future__ import annotations

import argparse
import datetime as dt
import getpass
import os
import sys
from pathlib import Path

from . import clock, crypto
from .backend import PolicyError, SoftwareBackend
from .format import FormatError, unpack_credential
from .policy import BindMode, Policy


def _read_passphrase(confirm: bool) -> bytes:
    env = os.environ.get("BURB_PASSPHRASE")
    if env is not None:
        return env.encode("utf-8")
    pw = getpass.getpass("Passphrase: ")
    if confirm:
        again = getpass.getpass("Confirm passphrase: ")
        if pw != again:
            _fail("passphrases do not match")
    if not pw:
        _fail("empty passphrase")
    return pw.encode("utf-8")


def _parse_time(text: str | None) -> int | None:
    """Parse a time bound: unix int, or ISO-8601, or ``+<window>`` relative."""
    if text is None:
        return None
    text = text.strip()
    if text.startswith("+"):
        return clock.now() + clock.parse_window(text[1:])
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return int(dt.datetime.fromisoformat(text).timestamp())
    except ValueError:
        _fail(f"invalid time: {text!r} (use unix seconds, ISO-8601, or +1h)")


def _fail(msg: str) -> "None":
    print(f"burb: error: {msg}", file=sys.stderr)
    raise SystemExit(2)


def _read_input(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read()
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        _fail(f"cannot read {path}: {exc}")


def _write_output(path: str, data: bytes) -> None:
    if path == "-":
        sys.stdout.buffer.write(data)
        return
    try:
        Path(path).write_bytes(data)
    except OSError as exc:
        _fail(f"cannot write {path}: {exc}")


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------
def cmd_encrypt(args) -> int:
    plaintext = _read_input(args.input)
    passphrase = _read_passphrase(confirm=True)
    blob = crypto.encrypt(
        plaintext,
        passphrase,
        window_seconds=clock.parse_window(args.window),
        max_age_windows=args.valid,
        drift_windows=args.drift,
        now=args.now,
    )
    _write_output(args.output, blob)
    return 0


def cmd_decrypt(args) -> int:
    blob = _read_input(args.input)
    passphrase = _read_passphrase(confirm=False)
    try:
        plaintext = crypto.decrypt(blob, passphrase, now=args.now)
    except (crypto.DecryptionError, FormatError) as exc:
        _fail(str(exc))
    _write_output(args.output, plaintext)
    return 0


def cmd_issue(args) -> int:
    plaintext = _read_input(args.input)
    policy = Policy.new(
        not_before=_parse_time(args.not_before),
        not_after=_parse_time(args.not_after),
        single_use=args.single_use,
        bind_mode=BindMode.TOFU if args.bind == "tofu" else BindMode.NONE,
    )
    passphrase = _read_passphrase(confirm=True)
    blob = SoftwareBackend().issue(plaintext, passphrase, policy, now=args.now)
    _write_output(args.output, blob)
    print(f"issued credential {policy.credential_id_hex}", file=sys.stderr)
    return 0


def cmd_open(args) -> int:
    blob = _read_input(args.input)
    passphrase = _read_passphrase(confirm=False)
    try:
        plaintext = SoftwareBackend().open(blob, passphrase, now=args.now)
    except PolicyError as exc:
        _fail(f"refused: {exc}")
    except (crypto.DecryptionError, FormatError) as exc:
        _fail(str(exc))
    _write_output(args.output, plaintext)
    if args.shred and args.input != "-":
        _shred(Path(args.input))
    return 0


def cmd_inspect(args) -> int:
    blob = _read_input(args.input)
    try:
        header, _, _ = unpack_credential(blob)
    except FormatError as exc:
        _fail(str(exc))
    print(header.policy.describe())
    return 0


def _shred(path: Path) -> None:
    """Best-effort overwrite-then-delete of a consumed credential file."""
    try:
        size = path.stat().st_size
        with open(path, "r+b") as fh:
            fh.write(os.urandom(size))
            fh.flush()
            os.fsync(fh.fileno())
        path.unlink()
    except OSError as exc:
        print(f"burb: warning: could not shred {path}: {exc}", file=sys.stderr)


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="burb",
        description="Offline, local-clock based encryption and constrained credentials.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def io_args(p):
        p.add_argument("-i", "--input", required=True, help="input file ('-' = stdin)")
        p.add_argument("-o", "--output", required=True, help="output file ('-' = stdout)")

    def now_arg(p):
        p.add_argument(
            "--now", type=int, default=None,
            help="override local clock (unix seconds); for testing",
        )

    p_enc = sub.add_parser("encrypt", help="time-window rotating-key encrypt")
    io_args(p_enc)
    p_enc.add_argument("--window", default="1h", help="window size (e.g. 30s,5m,1h,1d)")
    p_enc.add_argument("--valid", type=int, default=24, help="validity span in windows")
    p_enc.add_argument("--drift", type=int, default=1, help="clock-skew tolerance in windows")
    now_arg(p_enc)
    p_enc.set_defaults(func=cmd_encrypt)

    p_dec = sub.add_parser("decrypt", help="decrypt a rotating-key blob")
    io_args(p_dec)
    now_arg(p_dec)
    p_dec.set_defaults(func=cmd_decrypt)

    p_iss = sub.add_parser("issue", help="issue a constrained credential")
    io_args(p_iss)
    p_iss.add_argument("--not-before", help="earliest use (unix/ISO/+1h)")
    p_iss.add_argument("--not-after", help="latest use (unix/ISO/+1h)")
    p_iss.add_argument("--single-use", action="store_true", help="usable once per machine")
    p_iss.add_argument(
        "--bind", choices=["none", "tofu"], default="tofu",
        help="machine binding mode (default: tofu)",
    )
    now_arg(p_iss)
    p_iss.set_defaults(func=cmd_issue)

    p_open = sub.add_parser("open", help="open a constrained credential")
    io_args(p_open)
    p_open.add_argument("--shred", action="store_true", help="overwrite+delete on success")
    now_arg(p_open)
    p_open.set_defaults(func=cmd_open)

    p_ins = sub.add_parser("inspect", help="show a credential's policy (no decrypt)")
    p_ins.add_argument("-i", "--input", required=True, help="credential file ('-' = stdin)")
    p_ins.set_defaults(func=cmd_inspect)

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
