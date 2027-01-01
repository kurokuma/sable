"""P4のL2試験。検体が自分のメモリに展開した非実行データを、終了時の記録から見つける。"""

import os

import pytest

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")


@pytest.mark.case("T40-01", "L2")
def test_data_in_memory_is_found_with_its_address(lab, store, allow):
    _, report, detail = lab("F08")
    assert report.execution["stdout"] == "SABLE_F08_OK\r\n" and report.coverage["memory"]["complete"] is True, detail
    (dump,) = report.memory
    (start,) = [e for e in report.behavior if e.action == "process_start"]
    assert dump["process_id"] == start.subject.process_id
    # 実行前のファイルには、そのままの形では入っていない
    wanted = allow.resolve("F03", "binary").read()
    assert wanted not in allow.resolve("F08", "x64").read()
    (config,) = [c for c in report.configs if c.status == "ok"]
    assert config.CNCs == ["https://config.example.invalid:443/demo"] and config.source_sha256 == dump["sha256"]
    (found,) = [a for a in report.artifacts if a.method == "memory:fixture_binary"]
    address = int((found.name or "").removeprefix("memory-"), 16)
    (piece,) = [p for p in dump["pieces"] if p["address"] <= address < p["address"] + p["size"]]
    assert piece["protect"] == "rw-" and piece["image"] is False and piece["ns"] > start.monotonic_ns
    assert store.get_blob(found.sha256) == wanted and found.parent_sha256 == dump["sha256"]
    (event,) = [
        e for e in report.behavior if e.category == "memory" and e.parameters["address"] == hex(piece["address"])
    ]
    assert event.observed_or_inferred == "observed"


@pytest.mark.case("T40-07", "L2")
def test_memory_coverage_is_stated(lab):
    _, report, _ = lab("F08")
    assert report.memory[0]["synthetic"] is False and report.coverage["memory_read"] == "supported"
    assert report.memory[0]["method"] == "process_exit_snapshot"
    _, report, _ = lab("F16")  # 時間上限で止める直前の分
    assert report.coverage["memory_read"] == "supported" and {p["when"] for p in report.memory[0]["pieces"]} == {
        "stopped"
    }
    _, report, _ = lab("F06")
    assert len(report.memory) == 2 and report.coverage["memory"]["complete"] is True
