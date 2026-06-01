import pytest

from burb import crypto
from burb.backend import PolicyError, SoftwareBackend
from burb.format import ScryptParams
from burb.policy import BindMode, Policy
from burb.state import StateStore

FAST = ScryptParams(log2_n=8, r=8, p=1)
PASS = "issuer-secret"
DATA = b"the launch codes"


def make_backend(tmp_path, fingerprint="machine-A"):
    store = StateStore(tmp_path / "state.json")
    return SoftwareBackend(state_store=store, fingerprint=lambda: bytes(fingerprint, "utf-8"))


def issue(policy, now=1000):
    return SoftwareBackend().issue(DATA, PASS, policy, now=now, params=FAST)


def test_issue_open_roundtrip(tmp_path):
    cred = issue(Policy.new(bind_mode=BindMode.NONE))
    backend = make_backend(tmp_path)
    assert backend.open(cred, PASS, now=1000) == DATA


def test_wrong_passphrase_fails(tmp_path):
    cred = issue(Policy.new(bind_mode=BindMode.NONE))
    backend = make_backend(tmp_path)
    with pytest.raises(crypto.DecryptionError):
        backend.open(cred, "nope", now=1000)


def test_time_period_enforced(tmp_path):
    cred = issue(Policy.new(not_before=1000, not_after=2000, bind_mode=BindMode.NONE))
    backend = make_backend(tmp_path)
    assert backend.open(cred, PASS, now=1500) == DATA
    with pytest.raises(PolicyError):
        backend.open(cred, PASS, now=999)
    with pytest.raises(PolicyError):
        backend.open(cred, PASS, now=2001)


def test_single_use_rejects_second_open(tmp_path):
    cred = issue(Policy.new(single_use=True, bind_mode=BindMode.NONE))
    backend = make_backend(tmp_path)
    assert backend.open(cred, PASS, now=1000) == DATA
    with pytest.raises(PolicyError):
        backend.open(cred, PASS, now=1000)


def test_tofu_binds_first_machine(tmp_path):
    cred = issue(Policy.new(bind_mode=BindMode.TOFU))
    store = StateStore(tmp_path / "state.json")
    on_a = SoftwareBackend(state_store=store, fingerprint=lambda: b"machine-A")
    assert on_a.open(cred, PASS, now=1000) == DATA  # binds to A


def test_tofu_rejects_other_machine(tmp_path):
    cred = issue(Policy.new(bind_mode=BindMode.TOFU))
    store = StateStore(tmp_path / "state.json")
    SoftwareBackend(state_store=store, fingerprint=lambda: b"machine-A").open(
        cred, PASS, now=1000
    )
    # A different machine sharing the same state store is refused.
    on_b = SoftwareBackend(state_store=store, fingerprint=lambda: b"machine-B")
    with pytest.raises(PolicyError):
        on_b.open(cred, PASS, now=1000)


def test_tofu_same_machine_reopen_ok(tmp_path):
    cred = issue(Policy.new(bind_mode=BindMode.TOFU))  # not single-use
    store = StateStore(tmp_path / "state.json")
    backend = SoftwareBackend(state_store=store, fingerprint=lambda: b"machine-A")
    assert backend.open(cred, PASS, now=1000) == DATA
    assert backend.open(cred, PASS, now=1000) == DATA


def test_policy_tamper_breaks_open(tmp_path):
    cred = bytearray(issue(Policy.new(not_after=2000, single_use=True)))
    # Flip a byte in the policy region -> KEK/AAD mismatch -> crypto failure.
    # header: magic(8)+ver(1)+kdf prefix(11)+salt(16)=36, policy starts at 36.
    cred[40] ^= 0xFF
    backend = make_backend(tmp_path)
    with pytest.raises((crypto.DecryptionError, PolicyError)):
        backend.open(bytes(cred), PASS, now=1000)


def test_tpm_bind_mode_rejected_in_software():
    with pytest.raises(NotImplementedError):
        SoftwareBackend().issue(DATA, PASS, Policy.new(bind_mode=BindMode.TPM), params=FAST)
