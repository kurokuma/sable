"""F20: 登録済みの検体を、コントローラーが順に別々のジョブで解析する。結果の一覧を results/data/e2e.json に残す。"""

import json
import os
import platform
from pathlib import Path

import pytest

from sable.backends.pocketnt import PocketNT
from sable.core.controller import Controller
from sable.core.models import JobState, Profile

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")
ROOT = Path(__file__).resolve().parents[2]
# complete 以外で終わることが正しい検体。壊れた入力と、展開の上限を試す入れ子のZIP
PARTIAL = {"F09": ["zip"], "F10": ["incomplete"], "F11": ["truncated"], "F12": ["partial"], "F14": ["invalid"],
           "F18": ["bad_json", "truncated_config", "truncated_pe", "truncated_zip"]}  # fmt: skip
EXPECTED = {(f, v): JobState.partial for f, names in PARTIAL.items() for v in names}
EXPECTED[("F16", "x64")] = EXPECTED[("F26", "x64")] = JobState.timed_out
EXPECTED |= dict.fromkeys([("F20", "x64"), ("F22", "x64")], JobState.partial)  # 上限を超えることを試す検体


@pytest.mark.case("T60-04", "L5")
def test_every_registered_fixture(allow, store, tmp_path):
    home = Path(os.environ["SABLE_HOME"])
    backend = PocketNT(tmp_path / "rt", home / "guest", home / "base")
    c = Controller(store, allow, backend)
    rows, problems = [], []
    try:
        for fid, f in sorted(allow.by_id.items()):
            kinds = ["x64"] if f.fixture_kind == "benign_pe" else sorted(f.files)
            dynamic = [p for p in (Profile.diagnostic, Profile.standard) if p in f.profiles]
            profile = dynamic[0] if f.fixture_kind == "benign_pe" and dynamic else Profile.static
            for variant in kinds:
                job = c.wait(c.submit(fid, variant, profile).job_id, 120)
                row = {"fixture": fid, "variant": variant, "profile": profile, "state": job.state, "reason": job.reason,
                       "sha256": job.sample_sha256}  # fmt: skip
                rows.append(row)
                if job.state in (JobState.failed, JobState.rejected):
                    problems.append(row)
                    continue
                r = store.get_report(job.job_id)
                row |= {
                    "report_events": len(r.behavior),
                    "errors": [e.component for e in r.errors],
                    "coverage": r.coverage,
                }
                if job.state is not EXPECTED.get((fid, variant), JobState.complete):
                    problems.append(row)
                if profile.dynamic:
                    x = r.execution
                    row |= {"cleanup": x["cleanup"]["status"], "exit_code": x["exit_code"]}
                    wanted = f.expected.stdout if fid != "F16" else "SABLE_F16_WAITING\r\n"
                    if x["cleanup"]["status"] != "vm_destroyed" or (wanted is not None and x["stdout"] != wanted):
                        problems.append(row)
        assert not list((tmp_path / "rt").iterdir()) and store.lockdown() is None and store.verify() == []
    finally:
        c.close()
        target = ROOT / "results/data/e2e.json"
        target.write_text(json.dumps({
            "platform": platform.platform(), "capabilities": backend.capabilities().model_dump(mode="json"),
            "environment": backend.environment(), "rows": rows, "problems": problems}, ensure_ascii=False, indent=1,
            default=str), "utf-8")  # fmt: skip
    assert not problems, problems
    assert {r["fixture"] for r in rows} == set(allow.by_id)
    capability = backend.capabilities()
    assert capability.architectures == ["x64", "x86"] and capability.screenshot == "supported"


@pytest.mark.case("T60-02", "L2")
def test_screenshot_is_unsupported_without_a_runner(tmp_path):
    backend = PocketNT(tmp_path / "rt", tmp_path, tmp_path)
    assert backend.capabilities().screenshot == "unsupported" and backend.capabilities().architectures == []
