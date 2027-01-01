"""T60-06とT60-09: 再起動、復旧、削除、認証。"""

import sqlite3
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from sable.core.controller import Controller
from sable.core.models import JobState, Profile, utcnow
from sable.core.store import Store, StoreError, restore
from sable.web.server import create_app

AUTH = {"Authorization": "Bearer secret"}


@pytest.fixture
def c(store, allow):
    c = Controller(store, allow)
    yield c
    c.close()


def done(c, fid="F03", variant="json"):
    return c.wait(c.submit(fid, variant, Profile.static).job_id, 60)


@pytest.mark.case("T60-06", "L0")
def test_restart_keeps_results_and_closes_unfinished_jobs(c, store, allow, tmp_path):
    job = done(c)
    left = job.model_copy(update={"job_id": "a" * 32, "state": JobState.accepted})
    store.add_job(left, 1)
    store.transition(left.job_id, JobState.validating)
    before = store.get_report(job.job_id)
    store.close()
    again = Store(tmp_path / "store")
    c2 = Controller(again, allow)
    try:
        assert again.get_job(left.job_id).state is JobState.failed
        assert again.get_report(job.job_id) == before and again.verify() == []
        assert done(c2).state is JobState.complete
    finally:
        c2.close()
        again.close()


@pytest.mark.case("T60-06", "L0")
def test_backup_restores_and_damage_is_found(c, store, tmp_path):
    job = done(c)
    store.backup(tmp_path / "copy")
    done(c, "F09", "zip")
    restore(tmp_path / "copy", tmp_path / "back")
    back = Store(tmp_path / "back")
    assert [j.job_id for j in back.list_jobs()] == [job.job_id] and back.verify() == []
    assert back.get_report(job.job_id) == store.get_report(job.job_id)
    back.close()
    with pytest.raises(StoreError, match="空ではない"):
        restore(tmp_path / "copy", tmp_path / "back")
    digest = sqlite3.connect(tmp_path / "copy/sable.db").execute("SELECT sha256 FROM report").fetchone()[0]
    path = tmp_path / "copy/blobs" / digest[:2] / digest
    path.chmod(0o600)
    path.write_bytes(b"damaged")
    with pytest.raises(StoreError, match="壊れている"):
        restore(tmp_path / "copy", tmp_path / "other")
    assert not (tmp_path / "other").exists() and not list(tmp_path.glob("restore-*"))


@pytest.mark.case("T60-06", "L0")
def test_damaged_database_is_refused(c, store, tmp_path):
    done(c)
    store.backup(tmp_path / "copy")
    db = tmp_path / "copy/sable.db"
    data = bytearray(db.read_bytes())
    data[4096:12288] = b"\xff" * 8192
    db.write_bytes(data)
    with pytest.raises(StoreError, match="壊れている"):
        restore(tmp_path / "copy", tmp_path / "other")
    assert not (tmp_path / "other").exists()


@pytest.mark.case("T60-06", "L0")
def test_delete_and_prune_keep_shared_data_and_audit(c, store):
    first, second, other = done(c), done(c), done(c, "F09", "zip")
    store.delete_job(first.job_id)
    assert store.verify() == [] and store.get_blob(second.sample_sha256)
    assert store.prune(utcnow() - timedelta(days=1)) == []
    assert sorted(store.prune(utcnow() + timedelta(seconds=1))) == sorted([second.job_id, other.job_id])
    assert not list(store.blobs.glob("*/*")) and not list(store.events_dir.iterdir())
    assert sum(e["kind"] == "job_deleted" for e in store.audit_log()) == 3


@pytest.mark.case("T60-06", "L0")
def test_search(c, store):
    config, _ = done(c), done(c, "F09", "zip")
    assert config.job_id in [j.job_id for j in store.search("fixture-campaign-alpha")]
    assert [j.job_id for j in store.search(config.sample_sha256[:20])] == [config.job_id]
    assert store.search("%") == store.search("_x_") == store.search("' OR 1=1 --") == []


@pytest.mark.case("T60-09", "L0")
def test_reports_and_artifacts_need_the_token(c):
    job = done(c, "F09", "zip")
    with TestClient(create_app(c, "secret", {"127.0.0.1:8765"}), base_url="http://127.0.0.1:8765") as t:
        for path in ("", "/report", "/report?format=html", "/events", "/artifacts", "/configs", "/screenshots/1"):
            for headers in ({}, {"Authorization": "secret"}, {"Authorization": "Bearer "}, {"Cookie": "token=secret"}):
                r = t.get(f"/api/v1/jobs/{job.job_id}{path}", headers=headers)
                assert r.status_code == 401 and job.sample_sha256 not in r.text
        assert t.get("/api/v1/jobs?token=secret").status_code == 401
        found = t.get(f"/api/v1/jobs/{job.job_id}/artifacts", headers=AUTH).json()
        assert found and not any("data" in a for a in found)
        for bad in ("../../etc/passwd", "..%2f..%2fstore%2fsable.db", found[0]["sha256"]):  # 内容を取り出す経路はない
            assert t.get(f"/api/v1/jobs/{job.job_id}/artifacts/{bad}", headers=AUTH).status_code in (404, 405)


@pytest.mark.case("T60-09", "L0")
def test_compare_api(c):
    a, b = done(c, "F17", "a").job_id, done(c, "F17", "c").job_id
    with TestClient(create_app(c, "secret", {"127.0.0.1:8765"}), base_url="http://127.0.0.1:8765") as t:
        assert t.post("/api/v1/compare", json={"job_ids": [a, b]}).status_code == 401
        d = t.post("/api/v1/compare", headers=AUTH, json={"job_ids": [a, b]}).json()
        assert [r["job_id"] for r in d["reports"]] == [a, b] and len(d["sections"]) == 7
        for ids, code in (([a], 422), ([a] * 6, 422), ([a, "none"], 404)):
            assert t.post("/api/v1/compare", headers=AUTH, json={"job_ids": ids}).status_code == code
        assert [j["job_id"] for j in t.get("/api/v1/jobs?q=fixture-campaign-beta", headers=AUTH).json()] == [b]
