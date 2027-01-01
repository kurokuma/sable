"""T90-03: VMでの実行、保存済みの記録の再生、静的解析だけ、の結果を並べ、記録の出どころを混ぜないこと。"""

import os
from pathlib import Path

import pytest

from sable.backends.pocketnt import PocketNT
from sable.core.controller import Controller
from sable.core.models import JobState, Profile
from sable.reporting.compare import compare
from sable.reporting.similar import similar

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")


@pytest.mark.case("T90-03", "L5")
def test_backends_are_compared_by_origin(allow, store, tmp_path):
    home = Path(os.environ["SABLE_HOME"])
    c = Controller(store, allow, PocketNT(tmp_path / "rt", home / "guest", home / "base"))
    try:
        jobs = [c.submit("F04", "x64", Profile.standard), c.submit("F04", "x64", Profile.static),
                c.submit("F10", "full", Profile.static)]  # fmt: skip
        done = [c.wait(j.job_id, 120) for j in jobs]
        assert all(j.state is JobState.complete for j in done)
        reports = [store.get_report(j.job_id) for j in done]
    finally:
        c.close()
    d = compare(reports)
    live, static, replay = (r["records"] for r in d["reports"])
    assert live["executed"] and live["basis"].get("observed", 0) > 0 and "synthetic" not in live["basis"]
    assert not static["executed"] and static["basis"] == {} and static["backends"] == []
    assert not replay["executed"] and set(replay["basis"]) == {"synthetic"}
    assert set(live["backends"]).isdisjoint(replay["backends"]) and live["backends"]
    assert "file" not in live["unavailable"] and {"file", "registry"} <= static["unavailable"].keys()
    text = "\n".join(d["warnings"])
    assert "観測能力が異なる" in text and "解析方法が異なる" in text and "再生した" in text
    behavior = next(s for s in d["sections"] if s["name"] == "behavior")
    assert all(row["cells"][1]["state"] == "unobserved" for row in behavior["rows"])
    # 静的解析だけの結果との差は「違い」に数えない
    pair = next(p for p in similar(reports[:2])["pairs"])
    found = {s["name"]: s["counts"] for s in pair["sections"]}
    assert pair["same_file"] and found["behavior"]["different"] == 0 and found["behavior"]["unknown"] > 0
