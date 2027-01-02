"""P3のL2試験。実機のVMで実測した記録を、P3の後処理に通す。"""

import os

import pytest

from sable.core.models import JobState

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")


@pytest.mark.case("T30-04", "L2")
def test_file_written_by_the_sample_is_kept(lab, store):
    job, report, detail = lab("F04")
    assert job.state is JobState.complete and report.coverage["files"]["complete"] is True, detail
    mine = [a for a in report.artifacts if a.kind == "dropped"]
    # 検体は最後にこのファイルを消す。取れた版はすべて、検体が書いた二つの内容のどちらかである
    bodies = [store.get_blob(a.sha256) for a in mine]
    assert bodies[-1] == b"SABLE_F04_MARKER_MODIFIED" and set(bodies) <= {b"SABLE_F04_MARKER_CREATED", bodies[-1]}
    events = {f"event:{e.event_id}": e for e in report.behavior}
    for a in mine:
        assert a.name.endswith("\\fixture_scope\\marker.txt") and a.parent_sha256 == report.sample["sha256"]
        assert a.basis == "observed" and events[a.evidence_refs[0]].parameters["path"].endswith("marker.txt")


def test_signatures_use_observed_events(lab):
    """挙動シグネチャの実測側。再生の結果とは synthetic で分かれる。"""
    for fid, rule, technique in (
        ("F05", "fixture_registry_marker", "T1112"),
        ("F04", "fixture_marker_deleted", "T1070.004"),
    ):
        _, report, detail = lab(fid)
        got = {m.rule: m for m in report.matches if m.engine == "signature"}
        assert got[rule].status == "match" and got[rule].synthetic is False, detail
        ids = {f"event:{e.event_id}" for e in report.behavior if e.observed_or_inferred == "observed"}
        assert set(got[rule].evidence_refs) <= ids
        assert [a.technique for a in report.attack_mapping if a.source_rule == rule] == [technique]
        # 記録していない呼出しに頼るルールは、該当なしと言わない
        assert got["fixture_directory_listing"].status == "unknown"
        # CreateMutexWは記録しているので、欠落がなければ「呼んでいない」と言える
        assert report.coverage["api"]["complete"] and got["fixture_marker_mutex"].status == "no_match"
