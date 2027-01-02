"""利用者の検体の投入。中身はすべて試験用の合成データ。"""

import io
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import quote

import pytest
import pyzipper
from fastapi.testclient import TestClient

from sable.core import fetch as fetching
from sable.core.controller import Controller, Rejected
from sable.core.fetch import FetchError, fetch, public
from sable.core.fixtures import UPLOAD
from sable.core.models import Job, JobState, Profile
from sable.web.server import create_app

PASSWORD = "infected-試験"


@pytest.fixture
def c(store, allow):
    controller = Controller(store, allow)
    yield controller
    controller.close()


def archive(files, aes=True, password=PASSWORD):
    out = io.BytesIO()
    how = {"encryption": pyzipper.WZ_AES} if aes else {}
    with pyzipper.AESZipFile(out, "w", compression=pyzipper.ZIP_DEFLATED, **how) as z:
        if password:
            z.setpassword(password.encode())
        for name, body in files.items():
            z.writestr(name, body)
    return out.getvalue()


def test_upload_is_static_only_and_not_synthetic(c, allow, store):
    data = allow.resolve("F01", "x64").read() + b"https://upload.example.invalid/x"
    (job,) = c.submit_bytes("C:\\temp\\検体.exe", data)
    job = c.wait(job.job_id, 60)
    r = store.get_report(job.job_id)
    assert (job.fixture_id, job.name, job.source, job.profile) == (UPLOAD, "検体.exe", "upload", "static")
    assert r.fixture_mode is False and r.sample["synthetic"] is False and r.execution is None
    assert r.static["pe"]["machine"] == "x64" and store.get_blob(job.sample_sha256) == data
    found = [i for i in r.ioc_candidates if i.value == "https://upload.example.invalid/x"]
    assert found and not any(i.synthetic for i in r.ioc_candidates)


def test_upload_can_never_reach_a_vm(c, allow, store):
    class Trap:
        def recover(self):
            return []

        def __getattr__(self, name):
            raise AssertionError(name)

    with pytest.raises(Rejected):
        c.submit(UPLOAD, None, Profile.standard)
    c.backend = Trap()
    (job,) = c.submit_bytes("a.exe", allow.resolve("F00", "x64").read())  # 登録済みと同じ内容でも扱いは同じ
    assert c.wait(job.job_id, 60).state in (JobState.complete, JobState.partial)
    sample = c._unpack("a", b"x", "", "upload", "")[0]
    forged = Job(fixture_id=UPLOAD, variant="file", sample_sha256=sample.sha256, profile=Profile.standard)
    store.add_job(forged, 1)
    c._start(forged, sample)
    assert c.wait(forged.job_id, 60).state is JobState.rejected


def test_encrypted_zip(c, store):
    data = archive({"dir/one.bin": b"SABLE_ONE", "two.bin": b"SABLE_TWO", "empty": b""})
    jobs = [c.wait(j.job_id, 60) for j in c.submit_bytes("set.zip", data, PASSWORD)]
    assert [(j.name, j.source) for j in jobs] == [("dir/one.bin", "archive"), ("two.bin", "archive")]
    assert store.get_blob(jobs[0].sample_sha256) == b"SABLE_ONE"
    assert store.get_report(jobs[0].job_id).sample["origin"] == "set.zip"
    for password in ("", "wrong", "x" * 2000):
        with pytest.raises(Rejected, match="パスワード"):
            c.submit_bytes("set.zip", data, password)
    assert PASSWORD not in json.dumps(store.audit_log(), ensure_ascii=False)
    # 暗号化されていないZIPは、そのまま一件として解析する
    (job,) = c.submit_bytes("plain.zip", archive({"a.txt": b"text"}, aes=False, password=""))
    assert c.wait(job.job_id, 60).source == "upload"
    assert store.get_report(job.job_id).static["containers"][0]["members"][0]["name"] == "a.txt"


def test_hostile_archives(c):
    many = archive({f"{n}": b"x" for n in range(17)})
    huge = archive({"zeros": b"\0" * (33 << 20)})
    for data, why in ((many, "多すぎる"), (huge, "上限"), (b"", "空"), (b"x" * ((32 << 20) + 1), "上限")):
        with pytest.raises(Rejected, match=why):
            c.submit_bytes("a.zip", data, PASSWORD)
    (job,) = c.submit_bytes("broken.zip", b"PK\x03\x04broken")
    assert c.wait(job.job_id, 60).state is JobState.partial


def test_web_upload_and_delete(c, store):
    with TestClient(create_app(c, {"127.0.0.1:8765"}), base_url="http://127.0.0.1:8765") as web:
        data = archive({"one.bin": b"SABLE_ONE"})
        names = {"X-SABLE-Name": quote("検体.zip"), "X-SABLE-Password": quote(PASSWORD)}
        (job,) = web.post("/api/v1/uploads", headers=names, content=data).json()
        assert job["name"] == "one.bin"
        bad = web.post("/api/v1/uploads", headers={"X-SABLE-Password": "no"}, content=data)
        assert bad.status_code == 422 and "パスワード" in bad.json()["detail"]
        (plain,) = web.post("/api/v1/uploads?name=a.txt", content=b"SABLE_TWO").json()
        assert plain["name"] == "a.txt" and c.wait(plain["job_id"], 60)
        form = web.post("/api/v1/uploads", files={"file": ("a.txt", b"SABLE_TWO")})
        assert form.status_code == 415 and len(store.list_jobs(50, 0)) == 2
        assert web.post("/api/v1/uploads", content=b"x" * ((32 << 20) + 1)).status_code == 413
        off = web.post("/api/v1/urls", json={"url": "https://example.com/"})
        assert off.status_code == 422 and "無効" in off.json()["detail"]
        c.wait(job["job_id"], 60)
        assert web.delete(f"/api/v1/jobs/{job['job_id']}").status_code == 204
        assert web.get(f"/api/v1/jobs/{job['job_id']}").status_code == 404
        assert web.delete(f"/api/v1/jobs/{job['job_id']}").status_code == 404
        assert not (store.blobs / job["sample_sha256"][:2] / job["sample_sha256"]).exists()


@pytest.mark.parametrize("address", [
    "127.0.0.1", "10.0.0.1", "192.168.2.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fe80::1",
    "fd00::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::"])  # fmt: skip
def test_internal_addresses_are_refused(address):
    assert not public(address)


def test_urls_that_are_refused():
    assert public("93.184.215.14") and public("2606:4700::1111")
    for url in ("file:///etc/passwd", "ftp://example.com/", "http://", "http://a:b@example.com/", "http://127.0.0.1/",
                "http://localhost:8765/", "http://[::1]/", "http://2130706433/", "http://example.com/a b",
                "http://example.com:99999/"):  # fmt: skip
        with pytest.raises(FetchError):
            fetch(url, 100)


@pytest.fixture
def site(monkeypatch):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.seen.append(dict(self.headers))
            where = {
                "/to": "/dir/sample.bin?x=1",
                "/inside": "http://127.0.0.2/",
                "/loop": "/loop",
                "/file": "file:///x",
            }
            if self.path in where:
                self.send_response(302)
                self.send_header("Location", where[self.path])
                return self.end_headers()
            self.send_response(404 if self.path == "/none" else 200)
            self.send_header("Content-Length", "50" if self.path == "/short" else "9")
            self.end_headers()
            for b in b"SABLE_URL":
                self.wfile.write(bytes([b]))
                time.sleep(0.5 if self.path == "/slow" else 0)

        def log_message(self, *_):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    server.seen = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(fetching, "public", lambda a: a == "127.0.0.1")
    yield server, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def test_fetch(site, c, store, monkeypatch):
    server, base = site
    assert fetch(base + "/to", 9) == ("sample.bin", b"SABLE_URL", base + "/dir/sample.bin?x=1")
    assert set(server.seen[0]) == {"Host", "User-Agent", "Accept", "Accept-Encoding", "Connection"}
    for path, why in (("/inside", "内部"), ("/loop", "転送"), ("/file", "http"), ("/none", "404"), ("/short", "")):
        with pytest.raises(FetchError, match=why):
            fetch(base + path, 100)
    with pytest.raises(FetchError, match="上限"):
        fetch(base + "/x", 8)
    c.allow_url = True
    (job,) = c.submit_url(base + "/to")
    job = c.wait(job.job_id, 60)
    assert (job.name, job.source) == ("sample.bin", "url")
    assert store.get_report(job.job_id).sample["origin"].endswith("/dir/sample.bin?x=1")
    monkeypatch.setattr(fetching, "DEADLINE", 1.0)
    began = time.monotonic()
    with pytest.raises(FetchError):
        fetch(base + "/slow", 100)
    assert time.monotonic() - began < 3
