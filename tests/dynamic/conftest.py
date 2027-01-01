import os
from pathlib import Path

import pytest

from sable.backends.pocketnt import PocketNT
from sable.core.controller import Controller
from sable.core.models import JobState, Profile
from sable.runners import qemu


@pytest.fixture
def lab(tmp_path, store, allow, monkeypatch):
    home = Path(os.environ["SABLE_HOME"])
    backend = PocketNT(tmp_path / "rt", home / "guest", home / "base")
    booted = []
    build = qemu.build_argv
    monkeypatch.setattr(qemu, "build_argv", lambda s: booted.append(build(s)) or booted[-1])  # 記録だけで変更しない
    controller = Controller(store, allow, backend)

    def go(fid, profile=Profile.standard, points=None):
        before = len(booted)
        job = controller.wait(controller.submit(fid, "x64", profile, points).job_id, 120)
        assert job.state is not JobState.rejected, job.reason
        report = store.get_report(job.job_id) if job.state is not JobState.failed else None
        detail = (job.state, job.reason, report and report.execution)
        assert report, detail
        assert len(booted) == before + 1, "ジョブごとに新しいVMを一つ使う"
        assert report.execution["cleanup"]["status"] == "vm_destroyed", detail
        assert not list((tmp_path / "rt").iterdir()) and store.lockdown() is None, detail
        return job, report, detail

    go.booted, go.controller, go.backend = booted, controller, backend
    yield go
    controller.close()
