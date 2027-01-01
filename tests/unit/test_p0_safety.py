"""P0のL0試験。実行バックエンドをテストダブルに置き換え、拒否と停止だけを確かめる。"""

import json
import shutil
import threading
from pathlib import Path

import pytest

from sable.backends.pocketnt import PocketNT
from sable.core.controller import Controller, Rejected
from sable.core.fixtures import Allowlist, Catalog, FixtureError
from sable.core.models import Capabilities, Cleanup, ExecutionResult, JobState, Limits, Profile
from sable.core.policy import DriveSpec, PolicyViolation, VMSpec, check_spec
from sable.core.store import Store
from sable.runners import protocol, qemu


class FakeBackend:
    def __init__(self, result=None, blocked=(), leftovers=(), error=None, wait=False):
        self.result, self.blocked, self.leftovers, self.error, self.wait = result, list(blocked), leftovers, error, wait
        self.executed = 0
        self.entered = threading.Event()

    def capabilities(self):
        return Capabilities(backend="fake", backend_version="0", platform="test", architectures=["x64"])

    def recover(self):
        return list(self.leftovers)

    def preflight(self, sample, limits):
        return self.blocked

    def environment(self):
        return {"backend": "fake"}

    def execute(self, sample, companions, limits, cancel, points=()):
        self.points = list(points)
        self.executed += 1
        self.entered.set()
        if self.error:
            raise self.error
        if self.wait:
            assert cancel.wait(10)
            return done(stop_reason="cancelled", exit_code=None)
        return self.result


def done(cleanup="vm_destroyed", **kw):
    base = dict(started=True, stop_reason="exited", exit_code=0, stdout=b"SABLE_F00_BASIC_PROBE_OK\r\n")
    return ExecutionResult(**(base | kw), cleanup=Cleanup(status=cleanup))


@pytest.fixture
def make(store, allow):
    made = []

    def build(backend=None, allowlist=None):
        made.append(Controller(store, allowlist or allow, backend))
        return made[-1]

    yield build
    for c in made:
        c.close()


def run(c, fixture="F00", profile=Profile.standard):
    return c.wait(c.submit(fixture, "x64", profile).job_id, 60)


# --- T00-01 ---
@pytest.mark.case("T00-01", "L1")
def test_build_manifest_verifies_every_pe(allow):
    pes = [f for f in allow.catalog.fixtures if f.fixture_kind == "benign_pe"]
    assert len(pes) == 19
    for f in pes:
        assert f.variants == ["x64", "x86", "arm64"]
        for v in f.variants:
            assert allow.resolve(f.fixture_id, v).read()[:2] == b"MZ"


@pytest.mark.case("T00-01", "L1")
def test_sources_use_no_forbidden_api():
    """mock_malware_spec.md 2.2の禁止事項に当たるAPIがfixtureのソースに入っていないこと。"""
    banned = ["VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread", "QueueUserAPC",
              "SetWindowsHook", "CryptEncrypt", "URLDownload", "WinExec", "ShellExecute", "LoadLibrary",
              "GetProcAddress", "RunOnce", "CurrentVersion", "CreateService", "IsDebuggerPresent",
              "AdjustToken"]  # fmt: skip
    # F24だけは、設定の文字列を置いた領域の保護を変える。コードは実行しない。利用者が個別に認めた例外
    allowed = {"F24_code_region": {"VirtualAlloc", "VirtualProtect"}}
    for path in (Path(__file__).parents[2] / "fixtures/src").rglob("*.[ch]"):
        found = {b for b in banned if b in path.read_text("utf-8")}
        assert found <= allowed.get(path.parent.name, set()), path


# --- T00-02: 能力や条件が足りなければ開始しない ---
@pytest.mark.case("T00-02", "L0")
def test_no_start_when_preflight_fails(make, store):
    b = FakeBackend(done(), blocked=["/dev/kvmを使用できない"])
    c = make(b)
    job = run(c)
    assert job.state is JobState.rejected and "kvm" in job.reason
    assert b.executed == 0
    assert not any(e["kind"] == "vm_start" for e in store.audit_log())


@pytest.mark.case("T00-02", "L0")
def test_no_backend_never_falls_back(make):
    assert run(make(None)).state is JobState.rejected


@pytest.mark.case("T00-02", "L0")
def test_container_and_missing_images_block_pocketnt(tmp_path, allow):
    """コンテナ内ならそれ自体が拒否理由になる。イメージがなければ、どこでも拒否する。"""
    b = PocketNT(tmp_path / "rt", tmp_path / "guest", tmp_path / "base")
    reasons = " ".join(b.preflight(allow.resolve("F00", "x64"), Limits()))
    assert "基底イメージ" in reasons and ("コンテナ内" in reasons) == Path("/.dockerenv").exists()
    caps = b.capabilities()
    assert caps.process == "unsupported" and caps.nt_events == "unsupported" and not caps.architectures


@pytest.mark.case("T00-02", "L0")
def test_successful_double_reaches_complete(make, store):
    """テストダブルによる制御の確認。実行できた証明ではない。"""
    job = run(make(FakeBackend(done())))
    assert job.state is JobState.complete, job.reason
    r = store.get_report(job.job_id)
    assert r.execution["cleanup"]["status"] == "vm_destroyed" and r.coverage["nt_events"] == "unsupported"
    assert [(e.origin, e.action) for e in r.behavior] == [("runner", "guest_start"), ("runner", "guest_stop")]
    assert r.coverage["file"] == "unsupported" and r.coverage["observation"]["complete"] is False


# --- T00-04 ---
@pytest.fixture
def spec(tmp_path):
    job = tmp_path / "vm-1"
    job.mkdir()
    base = tmp_path / "base.img"
    for p in (base, job / "fixture.img", job / "scratch.img"):
        p.write_bytes(b"x")
    return VMSpec(
        qemu="/usr/bin/qemu", kernel="/k", initrd="/i", job_dir=str(job), limits=Limits(),
        drives=[DriveSpec(role="base", path=str(base), readonly=True),
                DriveSpec(role="fixture", path=str(job / "fixture.img"), readonly=True),
                DriveSpec(role="scratch", path=str(job / "scratch.img"), readonly=False)],
    )  # fmt: skip


def drive(spec, n, **change):
    drives = list(spec.drives)
    drives[n] = drives[n].model_copy(update=change)
    return {"drives": drives}


@pytest.mark.case("T00-04", "L0")
@pytest.mark.parametrize(
    "change",
    [
        lambda s: {"nics": ["user"]},
        lambda s: {"host_shares": ["/home"]},
        lambda s: {"passthrough": ["usb"]},
        lambda s: {"accel": "tcg"},
        lambda s: {"selftest": True},
        lambda s: {"drives": s.drives[:2]},
        lambda s: {"drives": [*s.drives, s.drives[2]]},
        lambda s: drive(s, 0, readonly=False),
        lambda s: drive(s, 1, readonly=False),
        lambda s: drive(s, 2, path="/etc/passwd"),
        lambda s: drive(s, 0, path="/nonexistent"),
        lambda s: {"kernel": "/k,readonly=off"},
    ],
)
def test_unsafe_vm_settings_are_refused(spec, change):
    assert check_spec(spec) == []
    bad = spec.model_copy(update=change(spec))
    assert check_spec(bad)
    with pytest.raises(PolicyViolation):
        qemu.build_argv(bad)


@pytest.mark.case("T00-04", "L0")
def test_command_line_has_no_network_or_share(spec):
    argv = qemu.build_argv(spec)
    assert argv[argv.index("-nic") + 1] == "none"
    joined = " ".join(argv)
    for word in ("netdev", "virtfs", "fsdev", "vhost", "vfio", "usb", "hostfwd", "virtio-net", "9p"):
        assert word not in joined
    assert "readonly=on" in joined and "spawn=deny" in joined


# --- T00-08 ---
@pytest.mark.case("T00-08", "L0")
def test_unregistered_hash_is_refused(allow):
    with pytest.raises(FixtureError):
        allow.lookup_sha256("0" * 64)
    f00 = allow.resolve("F00", "x64")
    assert allow.lookup_sha256(f00.sha256).fixture.fixture_id == "F00"


@pytest.fixture
def copied(tmp_path, allow):
    root = tmp_path / "fixtures"
    shutil.copytree(allow.root, root)
    return root


def tamper_binary(root):
    path = root / "build/F00.x64.exe"
    path.write_bytes(path.read_bytes() + b"x")


def tamper_source(root):
    with (root / "src/F00_basic_probe/main.c").open("a") as f:
        f.write("// changed\n")


def tamper_arch(root):
    path = root / "build/manifest.json"
    m = json.loads(path.read_text())
    m["artifacts"]["F00:x64"]["arch"] = "arm64"
    path.write_text(json.dumps(m))


def tamper_escape(root):
    path = root / "build/manifest.json"
    m = json.loads(path.read_text())
    m["artifacts"]["F00:x64"]["file"] = "../../../etc/hostname"
    path.write_text(json.dumps(m))


def tamper_symlink(root):
    path = root / "build/F00.x64.exe"
    path.rename(root / "build/real.exe")
    path.symlink_to("real.exe")


@pytest.mark.case("T00-08", "L0")
@pytest.mark.parametrize("tamper", [tamper_binary, tamper_source, tamper_arch, tamper_escape, tamper_symlink])
def test_manifest_mismatch_never_starts_vm(make, store, copied, tamper):
    b = FakeBackend(done())
    tamper(copied)
    c = make(b, Allowlist(copied))
    with pytest.raises(Rejected):
        c.submit("F00", "x64", Profile.standard)
    assert b.executed == 0 and store.list_jobs() == []
    assert store.audit_log()[-1]["kind"] == "submission_rejected"


@pytest.mark.case("T00-08", "L0")
def test_data_fixture_cannot_be_declared_dynamic():
    f = {"fixture_id": "F99", "name": "x", "fixture_kind": "static_data", "source": ["x"],
         "files": {"a": {"path": "x", "sha256": "0" * 64}}, "profiles": ["standard"]}  # fmt: skip
    with pytest.raises(ValueError):
        Catalog.model_validate({"schema_version": "1.0", "fixtures": [f]})


@pytest.mark.case("T00-08", "L0")
def test_static_only_fixture_is_not_executed(make):
    b = FakeBackend(done())
    assert run(make(b), "F01").state is JobState.rejected and b.executed == 0


# --- T00-09 ---
@pytest.mark.case("T00-09", "L0")
def test_cleanup_failure_stops_new_dynamic_jobs(make, store):
    b = FakeBackend(done(cleanup="failed"))
    c = make(b)
    assert run(c).state is JobState.failed
    assert store.lockdown() and any(e["kind"] == "safety_incident" for e in store.audit_log())
    b.result = done()
    assert run(c).state is JobState.rejected and b.executed == 1
    assert run(c, profile=Profile.static).state in (JobState.complete, JobState.partial)
    assert c.health()["dynamic_analysis"] is False
    with pytest.raises(Exception):  # noqa: B017
        store.release_lockdown(" ")
    store.release_lockdown("残存プロセスなしを確認")
    assert run(c).state is JobState.complete


@pytest.mark.case("T00-09", "L0")
def test_lockdown_survives_restart(tmp_path, allow):
    s = Store(tmp_path / "s")
    s.lock_down("test")
    s.close()
    s = Store(tmp_path / "s")
    assert s.lockdown() == "test"
    s.close()


@pytest.mark.case("T00-09", "L0")
def test_runner_failure_and_unknown_state(make, store):
    c = make(FakeBackend(done(stop_reason="runner_error", started=False, exit_code=None)))
    assert run(c).state is JobState.failed and store.lockdown() is None
    c = make(FakeBackend(error=RuntimeError("x")))
    assert run(c).state is JobState.failed
    assert store.lockdown()  # 破棄されたか分からないものは事故として扱う


@pytest.mark.case("T00-09", "L0")
def test_leftover_vm_blocks_startup(make, store):
    make(FakeBackend(done(), leftovers=["vm-x"]))
    assert "vm-x" in store.lockdown()


@pytest.mark.case("T00-09", "L0")
def test_low_disk_space_blocks(tmp_path, allow, monkeypatch):
    b = PocketNT(tmp_path / "rt", tmp_path, tmp_path)
    monkeypatch.setattr("sable.backends.pocketnt.shutil.disk_usage", lambda _: shutil._ntuple_diskusage(1, 1, 0))
    assert any("空き容量" in r for r in b.preflight(allow.resolve("F00", "x64"), Limits()))


@pytest.mark.case("T00-09", "L0")
def test_recover_removes_stale_vm_directory(tmp_path):
    b = PocketNT(tmp_path / "rt", tmp_path, tmp_path)
    stale = tmp_path / "rt/vm-old"
    stale.mkdir()
    (stale / "qemu.pid").write_text("1")  # 無関係のPIDには触らない
    assert b.recover() == [] and not stale.exists()


# --- 中止・時間上限（状態遷移のみ。実VMでの停止はT00-07/T20-08） ---
def test_cancel_and_timeout_states(make, store):
    b = FakeBackend(wait=True)
    c = make(b)
    job = c.submit("F16", "x64", Profile.standard)
    assert b.entered.wait(10)
    c.cancel(job.job_id)
    assert c.wait(job.job_id, 30).state is JobState.cancelled
    assert store.get_report(job.job_id).execution["stop_reason"] == "cancelled"
    c = make(FakeBackend(done(stop_reason="timeout", exit_code=None)))
    assert run(c, "F16").state is JobState.timed_out


# --- T00-11 ---
@pytest.mark.case("T00-11", "L0")
def test_truncated_output_is_partial(make, store):
    job = run(make(FakeBackend(done(stop_reason="limit", truncated=True, exit_code=None))))
    assert job.state is JobState.partial
    assert any(e.kind == "limit" for e in store.get_report(job.job_id).errors)


@pytest.mark.case("T00-11", "L0")
def test_store_quota(tmp_path):
    s = Store(tmp_path / "s", max_bytes=1000)
    with pytest.raises(Exception, match="上限"):
        s.put_blob(b"x" * 2000)
    s.close()


@pytest.mark.case("T00-11", "L0")
@pytest.mark.parametrize(
    "frame", [b"\0" * 8, b"\x5a\x63\0\0\0\0\0\0", b"\x5a\x02\0\0\xff\xff\xff\xff", b"\x5a\x02\x01\0\0\0\0\0"]
)
def test_malformed_guest_frames_are_refused(frame):
    with pytest.raises(protocol.ProtocolError):
        protocol.Decoder().feed(frame)


def test_frames_split_at_any_byte():
    frame = protocol.HEADER.pack(0x5A, 2, 0, 5) + b"hello"
    d = protocol.Decoder()
    assert [x for b in frame * 2 for x in d.feed(bytes([b]))] == [(protocol.Kind.STDOUT, b"hello")] * 2


def test_fixture_disk_rejects_paths():
    for name in ("../x", "a/b", "", ".x", "a" * 32, "a b"):
        with pytest.raises(ValueError):
            protocol.fixture_disk([(name, b"")], 1)
