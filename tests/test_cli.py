import subprocess
import sys

import pytest

from burb import cli


def run(args, env, input_path=None):
    """Invoke the CLI in-process, capturing SystemExit."""
    try:
        return cli.main(args)
    except SystemExit as exc:  # argparse / _fail
        return exc.code


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("BURB_PASSPHRASE", "cli-secret")
    monkeypatch.setenv("BURB_STATE_FILE", str(tmp_path / "state.json"))
    monkeypatch.setenv("BURB_MACHINE_ID", "cli-machine")
    return tmp_path


def test_encrypt_decrypt_roundtrip(env, monkeypatch):
    plain = env / "p.txt"
    plain.write_bytes(b"hello world")
    blob = env / "c.bin"
    out = env / "out.txt"

    assert cli.main(["encrypt", "-i", str(plain), "-o", str(blob),
                     "--window", "30s", "--valid", "2", "--now", "1000"]) == 0
    assert cli.main(["decrypt", "-i", str(blob), "-o", str(out),
                     "--now", "1000"]) == 0
    assert out.read_bytes() == b"hello world"


def test_decrypt_expired_exits_nonzero(env):
    plain = env / "p.txt"
    plain.write_bytes(b"data")
    blob = env / "c.bin"
    out = env / "out.txt"
    cli.main(["encrypt", "-i", str(plain), "-o", str(blob),
              "--window", "30s", "--valid", "1", "--now", "1000"])
    with pytest.raises(SystemExit) as exc:
        cli.main(["decrypt", "-i", str(blob), "-o", str(out), "--now", "100000"])
    assert exc.value.code == 2


def test_issue_open_and_single_use(env):
    plain = env / "p.txt"
    plain.write_bytes(b"licensed content")
    cred = env / "cred.burb"
    out = env / "out.txt"

    assert cli.main(["issue", "-i", str(plain), "-o", str(cred),
                     "--not-after", "+1h", "--single-use", "--bind", "tofu",
                     "--now", "1000"]) == 0
    # inspect does not need the passphrase
    assert cli.main(["inspect", "-i", str(cred)]) == 0
    # first open succeeds
    assert cli.main(["open", "-i", str(cred), "-o", str(out), "--now", "1000"]) == 0
    assert out.read_bytes() == b"licensed content"
    # second open refused (single-use)
    with pytest.raises(SystemExit) as exc:
        cli.main(["open", "-i", str(cred), "-o", str(out), "--now", "1000"])
    assert exc.value.code == 2


def test_open_shred_deletes_file(env):
    plain = env / "p.txt"
    plain.write_bytes(b"x")
    cred = env / "cred.burb"
    out = env / "out.txt"
    cli.main(["issue", "-i", str(plain), "-o", str(cred), "--bind", "none", "--now", "1000"])
    cli.main(["open", "-i", str(cred), "-o", str(out), "--shred", "--now", "1000"])
    assert not cred.exists()
