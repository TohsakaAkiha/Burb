from burb.state import StateStore


def test_record_use_binds_and_counts(tmp_path):
    store = StateStore(tmp_path / "state.json")
    cid = "abc123"
    rec = store.record_use(cid, "fingerprint-A")
    assert rec.bound_fingerprint == "fingerprint-A"
    assert rec.used_count == 1

    rec = store.record_use(cid, "fingerprint-A")
    assert rec.used_count == 2
    # binding does not change on subsequent uses
    assert rec.bound_fingerprint == "fingerprint-A"


def test_state_persists_across_instances(tmp_path):
    path = tmp_path / "sub" / "state.json"
    StateStore(path).record_use("cid", "fp")
    reopened = StateStore(path)
    rec = reopened.get("cid")
    assert rec.used_count == 1
    assert rec.bound_fingerprint == "fp"


def test_unknown_credential_is_empty(tmp_path):
    store = StateStore(tmp_path / "state.json")
    rec = store.get("missing")
    assert rec.used_count == 0
    assert rec.bound_fingerprint is None


def test_atomic_write_leaves_no_tmp(tmp_path):
    store = StateStore(tmp_path / "state.json")
    store.record_use("cid", "fp")
    leftovers = list(tmp_path.glob("*.tmp"))
    assert leftovers == []
