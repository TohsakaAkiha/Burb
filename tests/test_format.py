from burb.format import (
    CredentialHeader,
    RotatingHeader,
    ScryptParams,
    pack_credential,
    pack_rotating,
    unpack_credential,
    unpack_rotating,
)
from burb.policy import BindMode, Policy


def test_rotating_header_roundtrip():
    header = RotatingHeader(
        params=ScryptParams(log2_n=14, r=8, p=1),
        salt=b"\x01" * 16,
        window_seconds=3600,
        max_age_windows=24,
        drift_windows=1,
        nonce=b"\x02" * 12,
    )
    blob = pack_rotating(header, b"CIPHERTEXT")
    parsed, header_bytes, ct = unpack_rotating(blob)
    assert parsed == header
    assert ct == b"CIPHERTEXT"
    assert header_bytes == header.pack()


def test_credential_header_roundtrip():
    policy = Policy.new(
        not_before=1000, not_after=2000, single_use=True, bind_mode=BindMode.TOFU
    )
    header = CredentialHeader(
        params=ScryptParams(),
        salt=b"\x03" * 16,
        policy=policy,
        wrap_nonce=b"\x04" * 12,
        wrapped_key=b"\x05" * 48,
        content_nonce=b"\x06" * 12,
    )
    blob = pack_credential(header, b"CONTENT")
    parsed, header_bytes, ct = unpack_credential(blob)
    assert parsed.policy == policy
    assert parsed.salt == header.salt
    assert parsed.wrapped_key == header.wrapped_key
    assert ct == b"CONTENT"
    assert header_bytes == header.pack()


def test_policy_roundtrip_open_ended():
    policy = Policy.new(bind_mode=BindMode.NONE)
    parsed = Policy.unpack(policy.pack())
    assert parsed == policy
    assert parsed.not_before is None
    assert parsed.not_after is None
    assert parsed.single_use is False
