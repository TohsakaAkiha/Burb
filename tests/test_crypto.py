import pytest

from burb import crypto
from burb.format import ScryptParams

# Cheap KDF so the test suite stays fast.
FAST = ScryptParams(log2_n=8, r=8, p=1)
WINDOW = 30
PASS = "correct horse battery staple"


def _enc(now, **kw):
    return crypto.encrypt(
        b"top secret payload",
        PASS,
        window_seconds=WINDOW,
        max_age_windows=2,
        drift_windows=1,
        now=now,
        params=FAST,
        **kw,
    )


def test_roundtrip_same_window():
    blob = _enc(now=1000)
    assert crypto.decrypt(blob, PASS, now=1000) == b"top secret payload"


def test_decrypt_within_validity_span():
    # created at epoch floor(1000/30)=33; valid for 2 windows + drift.
    blob = _enc(now=1000)
    # one window later still ok
    assert crypto.decrypt(blob, PASS, now=1000 + WINDOW) == b"top secret payload"
    # two windows later still ok (max_age=2)
    assert crypto.decrypt(blob, PASS, now=1000 + 2 * WINDOW) == b"top secret payload"


def test_decrypt_expired():
    blob = _enc(now=1000)
    far_future = 1000 + 10 * WINDOW
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(blob, PASS, now=far_future)


def test_wrong_passphrase():
    blob = _enc(now=1000)
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(blob, "wrong passphrase", now=1000)


def test_tampered_ciphertext():
    blob = bytearray(_enc(now=1000))
    blob[-1] ^= 0xFF
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(bytes(blob), PASS, now=1000)


def test_tampered_header_param():
    # Flip a byte inside the header (window_seconds region) -> AAD mismatch.
    blob = bytearray(_enc(now=1000))
    # header magic(4)+ver(1)+kdf_id(1)+log2_n(1)+r(4)+p(4)+salt_len(1)+salt(16)=32
    blob[33] ^= 0xFF
    with pytest.raises(crypto.DecryptionError):
        crypto.decrypt(bytes(blob), PASS, now=1000)


def test_window_keys_rotate():
    master = crypto.derive_master_key(b"x", b"s" * 16, FAST)
    assert crypto.derive_window_key(master, 1) != crypto.derive_window_key(master, 2)
