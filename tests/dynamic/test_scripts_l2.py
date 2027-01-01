"""スクリプト、引数、HTTPSの中身。実機のVMで、ここに書いた無害なスクリプトと登録済みの検体だけを動かす。"""

import os

import pytest

from sable.core.fixtures import RunOptions
from sable.core.models import JobState

pytestmark = pytest.mark.skipif(not os.environ.get("SABLE_L2"), reason="基底イメージのある実機でのみ実行")
FILE = "%TEMP%\\sable_script.txt"
SCRIPTS = {
    "a.bat": f'@echo off\r\necho SABLE_%~1_%~2> "{FILE}"\r\ntype "{FILE}"\r\ndel "{FILE}"\r\nexit /b 7\r\n',
    "a.vbs": 'Set f = CreateObject("Scripting.FileSystemObject")\r\n'
             'p = f.GetSpecialFolder(2) & "\\sable_script.txt"\r\n'
             "Set t = f.CreateTextFile(p, True)\r\nt.WriteLine \"SABLE\"\r\nt.Close\r\nf.DeleteFile p\r\n"
             'WScript.Echo "SABLE_" & WScript.Arguments(0) & "_" & WScript.Arguments(1)\r\nWScript.Quit 7\r\n',
    "a.js": 'var f = new ActiveXObject("Scripting.FileSystemObject");\r\n'
            'var p = f.GetSpecialFolder(2) + "\\\\sable_script.txt";\r\n'
            'var t = f.CreateTextFile(p, true); t.WriteLine("SABLE"); t.Close(); f.DeleteFile(p);\r\n'
            'WScript.Echo("SABLE_" + WScript.Arguments(0) + "_" + WScript.Arguments(1)); WScript.Quit(7);\r\n',
    "a.ps1": '$p = Join-Path $env:TEMP "sable_script.txt"\r\n[IO.File]::WriteAllText($p, "SABLE")\r\n'
             '[IO.File]::Delete($p)\r\nWrite-Output "SABLE_$($args[0])_$($args[1])"\r\nexit 7\r\n',
}  # fmt: skip
URL = "https://tls.example.invalid/sable?x=1"
FETCH = {
    "a.bat": f'@curl.exe -s -A SABLE-TEST -d "sable-body" {URL}\r\n',
    "a.js": 'var r = new ActiveXObject("MSXML2.XMLHTTP"); r.open("POST", "' + URL + '", false);\r\n'
            'r.send("sable-body");\r\n'
            "WScript.Echo(r.responseText);\r\n",
    "a.ps1": '$c = New-Object Net.WebClient; $c.Headers.Add("User-Agent", "SABLE-TEST")\r\n'
             f'Write-Output $c.UploadString("{URL}", "sable-body")\r\n',
}  # fmt: skip


@pytest.fixture
def run(lab, store):
    store.permit_execution("試験用の保存先")

    def go(name, data, **options):
        (job,) = lab.controller.submit_bytes(name, data, execute=True, options=RunOptions(**options))
        job = lab.controller.wait(job.job_id, 120)
        r = store.get_report(job.job_id)
        return job, r, (job.state, job.reason, r.execution, r.errors, r.network)

    return go


def whole(r, detail):
    """スクリプトを動かすプログラムは書くファイルとメモリが多く、そこだけは保存の上限に達してよい。"""
    assert r.coverage["record_check"]["status"] == "consistent", r.coverage["record_check"]
    assert r.coverage["observation"]["complete"] is True, r.coverage["observation"]
    assert {(e.component, e.kind) for e in r.errors if e.kind != "unsupported"} <= {
        ("files", "limit"), ("memory", "limit")}, detail  # fmt: skip


@pytest.mark.case("SCR-01", "L2")
@pytest.mark.parametrize("name", SCRIPTS)
def test_script_runs_with_its_arguments(run, name):
    _, r, detail = run(name, SCRIPTS[name].encode(), arguments='one "two words"')
    whole(r, detail)
    assert r.execution["stdout"].strip() == "SABLE_one_two words" and r.execution["exit_code"] == 7, detail
    mine = {e.parameters["operation"] for e in r.behavior
            if str(e.parameters.get("path", "")).lower().endswith("sable_script.txt")}  # fmt: skip
    assert {"create", "write", "delete"} <= mine, mine


@pytest.mark.case("TLS-01", "L2")
@pytest.mark.parametrize("name", FETCH)
def test_contents_of_https_are_recorded(run, name):
    _, r, detail = run(name, FETCH[name].encode())
    assert "SABLE simulated response" in r.execution["stdout"], detail
    (web,) = [f for f in r.network if f["tls"]]
    (asked,) = web["http"]
    assert (asked["method"], asked["host"], asked["uri"], asked["status"]) == (
        "POST", "tls.example.invalid", "/sable?x=1", 200), detail  # fmt: skip
    assert asked["request_body_bytes"] == 10 and web["destination"].startswith("198.18.")
    assert not [f for f in r.network if f["destination"] == "127.0.0.2"]
    found = {(i.type, i.value) for i in r.ioc_candidates if i.basis == "observed"}
    assert ("url", URL) in found, found
    if (
        name == "a.bat"
    ):  # curlでは別のサービスが証明書の一覧を取りに行く。ほかは検体のプロセス自身なので、区別せずに残す
        assert not [v for _, v in found if "windowsupdate" in v], found
    whole(r, detail)


@pytest.mark.case("RUN-01", "L2")
def test_time_and_library_function_can_be_chosen(run, allow):
    job, r, detail = run("a.bat", b"@ping -n 60 127.0.0.1 >nul\r\n", seconds=5)
    assert job.state is JobState.timed_out, detail
    job, r, detail = run("a.dll", allow.resolve("F27", "x64").read(), entry="sable_f27_entry", seconds=30)
    assert job.state is JobState.complete and r.execution["library"]["export"] == "sable_f27_entry", detail
