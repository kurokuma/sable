import pytest

from sable.core.models import TERMINAL, TRANSITIONS, Event, Job, JobState, Profile
from sable.core.store import Store, StoreError


def job():
    return Job(fixture_id="F00", variant="x64", sample_sha256="0" * 64, profile=Profile.static)


def test_replay_cannot_claim_to_be_observed():
    base = dict(job_id="j", seq=0, category="file", action="x")
    with pytest.raises(ValueError):
        Event(**base, origin="fixture_replay", observed_or_inferred="observed")
    with pytest.raises(ValueError):
        Event(**base, origin="direct_nt", observed_or_inferred="synthetic")


def test_states(store):
    assert set(TRANSITIONS) == set(JobState)
    j = job()
    store.add_job(j, 1)
    with pytest.raises(StoreError):
        store.transition(j.job_id, JobState.complete)
    with pytest.raises(StoreError):
        store.delete_job(j.job_id)
    assert [x.job_id for x in store.recover()] == [j.job_id]
    assert store.get_job(j.job_id).state in TERMINAL
    with pytest.raises(StoreError):
        store.transition(j.job_id, JobState.queued)
    store.delete_job(j.job_id)
    with pytest.raises(KeyError):
        store.get_job(j.job_id)


def test_blob_integrity_and_references(store):
    digest = store.put_blob(b"data")
    assert store.get_blob(digest) == b"data"
    path = store.blobs / digest[:2] / digest
    path.chmod(0o600)
    path.write_bytes(b"changed")
    with pytest.raises(StoreError):
        store.get_blob(digest)
    for bad in ("../../etc/passwd", "0" * 63, "G" * 64):
        with pytest.raises(StoreError):
            store.get_blob(bad)


def test_events_are_indexed(store):
    j = job()
    store.add_job(j, 1)
    store.save_events(j.job_id, [
        Event(job_id=j.job_id, seq=n, origin="runner", category=c, action="a", observed_or_inferred="observed")
        for n, c in enumerate(["process", "file", "process"])])  # fmt: skip
    assert [e.seq for e in store.events(j.job_id, "process")] == [0, 2]
    assert [e.seq for e in store.events(j.job_id, limit=1, offset=1)] == [1]


def test_backup_is_usable(store, tmp_path):
    j = job()
    store.add_job(j, 1)
    digest = store.put_blob(b"x")
    store.backup(tmp_path / "copy")
    copy = Store(tmp_path / "copy")
    assert copy.get_job(j.job_id) == j and copy.get_blob(digest) == b"x"
    copy.close()
