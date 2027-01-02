"""Win32 APIの記録、インポート表の復元、CAPEのシグネチャ。実機のVMで、無害な検体だけを動かす。"""

import os

import pefile
import pytest

from sable.core.models import Origin, Profile

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")


@pytest.mark.case("API-03", "L2")
@pytest.mark.parametrize("arch", ["x64", "x86"])
def test_registry_and_exit_are_recorded_with_their_arguments(lab, store, arch):
    job = lab.controller.wait(lab.controller.submit("F05", arch, Profile.standard).job_id, 120)
    r = store.get_report(job.job_id)
    cover = r.coverage["api"]
    assert cover["complete"] and not cover["overwritten"] and not cover["reached_limit"], cover
    mine = [e for e in r.behavior if e.origin is Origin.direct_api]
    assert len(mine) == cover["count"] and mine[-1].action == "ExitProcess"
    (written,) = [e for e in mine if e.action.startswith("RegSetValueEx")]
    assert written.outcome == "success" and written.parameters["ValueName"]
    (nt,) = [e for e in r.behavior if e.action == "NtSetValueKey"]
    took = (nt.monotonic_ns or 0) - (written.monotonic_ns or 0)
    assert 0 <= took <= written.parameters["elapsed_ns"] and nt.parameters["value"] == written.parameters["ValueName"]


@pytest.mark.case("API-03", "L2")
def test_places_are_not_called_overwritten_when_libraries_go(lab):
    _, r, detail = lab("F06")
    assert r.coverage["api"]["processes"] == 2 and not r.coverage["api"]["overwritten"], detail  # 親と子


@pytest.mark.case("IMP-03", "L2")
@pytest.mark.parametrize("arch", ["x64", "x86"])
def test_imports_are_read_from_memory(lab, store, arch):
    """検体自身の表と突き合わせる。F28はコードを自分で書き換えるので、終了時の内容が取り出される。"""
    job = lab.controller.wait(lab.controller.submit("F28", arch, Profile.standard).job_id, 120)
    r = store.get_report(job.job_id)
    (found,) = [i for i in r.imports if i["kind"] == "program"]
    wanted = {n for names in r.static["pe"]["imports"].values() for n in names}
    assert found["table_written"] and wanted <= {f["function"] for f in found["functions"]}
    pe = pefile.PE(data=store.get_blob(found["sha256"]))
    assert wanted <= {i.name.decode() for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}


@pytest.mark.case("SIG-03", "L2")
def test_signatures_of_cape_see_the_record(lab):
    if "SABLE_CAPE_SIGNATURES" not in os.environ:
        pytest.skip("CAPEのシグネチャが入っていない")
    _, quiet, _ = lab("F00")
    assert not [m for m in quiet.matches if m.engine == "cape"], quiet.matches
    _, r, detail = lab("F22")
    hits = {m.rule: m for m in r.matches if m.engine == "cape"}
    assert "anomalous_deletefile" in hits, detail
    known = {e.event_id for e in r.behavior}
    assert hits["anomalous_deletefile"].evidence_refs
    assert all(x.removeprefix("event:") in known for m in hits.values() for x in m.evidence_refs)
    assert r.coverage["cape_signatures"]["status"] == "ok" and r.coverage["cape_signatures"]["unknown"]
