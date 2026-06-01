from burb import machine


def test_default_fingerprint_is_32_bytes():
    fp = machine.default_fingerprint()
    assert isinstance(fp, bytes)
    assert len(fp) == 32


def test_fingerprint_stable_across_calls():
    assert machine.default_fingerprint() == machine.default_fingerprint()


def test_override_via_env(monkeypatch):
    monkeypatch.setenv("BURB_MACHINE_ID", "machine-A")
    fp_a = machine.default_fingerprint()
    monkeypatch.setenv("BURB_MACHINE_ID", "machine-B")
    fp_b = machine.default_fingerprint()
    assert fp_a != fp_b
    # And stable for the same id.
    monkeypatch.setenv("BURB_MACHINE_ID", "machine-A")
    assert machine.default_fingerprint() == fp_a
