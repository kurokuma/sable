"""スクリプト、引数、HTTPSの中身。実機のVMで、ここに書いた無害なスクリプトと登録済みの検体だけを動かす。"""

import base64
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
B64 = base64.b64encode('Write-Output "SABLE_B64"'.encode("utf-16-le")).decode()
ASSEMBLY = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\Accessibility.dll"
HIDDEN = {  # 元の文には現れず、動かして初めてできる文字列
    "a.ps1": ("$a='Write-Out'; Invoke-Expression ($a + 'put SABLE_' + 'INNER')\r\n"
              f"$b = [Convert]::FromBase64String('{B64}')\r\n"
              "& ([ScriptBlock]::Create([Text.Encoding]::Unicode.GetString($b)))\r\n",
              ["Write-Output SABLE_INNER", 'Write-Output "SABLE_B64"'], "PowerShell"),
    "a.js": ("eval(\"WScript.Echo('SABLE_\" + \"INNER')\");\r\n"
             "new ActiveXObject('WScript.Shell').Run('cmd.exe /c ec' + 'ho SABLE_RUN', 0, true);\r\n",
             ['IHost.Echo("SABLE_INNER")', 'Run("cmd.exe /c echo SABLE_RUN"'], "JScript"),
    "a.vbs": ('Execute "WScript.Echo ""SABLE_" & "INNER"""\r\n'
              'CreateObject("WScript.Shell").Run "cmd.exe /c ec" & "ho SABLE_RUN", 0, True\r\n',
              ['WScript.Echo "SABLE_INNER"', 'Run("cmd.exe /c echo SABLE_RUN"'], "VBScript"),
    "a.bat": ("@C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -Command "
              "\"iex ('Write-Output SABLE_'+'INNER')\"\r\n",
              ["Write-Output SABLE_INNER"], "PowerShell"),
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


@pytest.mark.case("SCR-06", "L2")
def test_who_changed_what_and_the_whole_registry_value(run):
    """子のreg.exeが書いた長い値が切れずに残り、書いたプロセスと、その親をたどれる。自動起動の場所には書かない。"""
    text = "C:\\sable_test\\" + "a" * 300
    _, r, detail = run("a.bat", f'@reg.exe add HKCU\\Software\\SableTest /v Long /d "{text}" /f\r\n'.encode())
    whole(r, detail)
    (e,) = [e for e in r.behavior if e.parameters.get("value") == "Long" and e.parameters["operation"] == "set_value"]
    assert e.parameters["data_text"] == text and e.subject.process_name == "reg.exe", e
    first = next(x for x in r.behavior if x.action == "process_start")
    assert e.subject.parent_ref == first.subject.process_id, (e.subject, first.subject)


@pytest.mark.case("SCR-03", "L2")
@pytest.mark.parametrize("name", HIDDEN)
def test_what_a_script_unfolds_is_recorded(run, name):
    source, expected, host = HIDDEN[name]
    _, r, detail = run(name, source.encode())
    assert "SABLE_INNER" in r.execution["stdout"], detail
    shown = [s["text"] or "" for s in r.scripts if s["host"].startswith(host)]
    for text in expected:
        assert text not in source and any(text in s for s in shown), (text, shown)
    assert r.coverage["scripts"]["complete"] is True, r.coverage["scripts"]
    whole(r, detail)


@pytest.mark.case("SCR-04", "L2")
def test_program_loaded_from_memory_by_net_is_kept(run, store):
    """Windows付属の、関数を呼ばないDLLを、中身のバイト列から読み込む。"""
    source = f"[Reflection.Assembly]::Load([IO.File]::ReadAllBytes('{ASSEMBLY}')).FullName"
    _, r, detail = run("a.ps1", source.encode())
    assert "Accessibility" in r.execution["stdout"], detail
    (program,) = [s for s in r.scripts if s["program"]]
    assert program["host"] == "DotNet" and store.get_blob(program["sha256"])[:2] == b"MZ"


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


PORTS = """
function Ask($where, $port, $text) {
  $c = New-Object Net.Sockets.TcpClient
  try { $c.Connect($where, $port) } catch { return 'REFUSED' }
  $s = $c.GetStream(); $s.ReadTimeout = 5000
  $b = [Text.Encoding]::ASCII.GetBytes($text); $s.Write($b, 0, $b.Length)
  $got = ''
  if ($text.StartsWith('GET ')) { $got = (New-Object IO.StreamReader($s)).ReadToEnd() }
  $c.Close()
  if ($got.Contains('SABLE simulated response')) { 'PAGE' } else { 'SENT' }
}
$web = "GET /odd HTTP/1.1`r`nHost: ports.example.invalid`r`n`r`n"
Write-Output ('raw ' + (Ask 'ports.example.invalid' 50123 'SABLE_RAW'))
Write-Output ('first ' + (Ask '203.0.113.9' 1 'SABLE_FIRST'))
Write-Output ('last ' + (Ask '203.0.113.9' 65535 $web))
Write-Output ('self ' + (Ask '127.0.0.1' 50999 'SABLE_SELF'))
$mine = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Any, 8443); $mine.Start()
Write-Output ('taken ' + (Ask '203.0.113.9' 8443 $web) + ' ' + $mine.Pending())
$own = New-Object Net.Sockets.TcpClient; $own.Connect('127.0.0.1', 8443); Start-Sleep -Milliseconds 300
Write-Output ('own ' + $mine.Pending())
$held = foreach ($n in 1..300) { $c = New-Object Net.Sockets.TcpClient; $c.Connect('203.0.113.9', 20000 + $n); $c }
Write-Output ('held ' + $held.Count + ' ' + (Ask '203.0.113.9' 30000 $web))
"""


@pytest.mark.case("UNP-06", "L2")
def test_simulated_peer_answers_on_every_port(run):
    """VMの外を指す接続はどのポートでも受け、検体が自分で待ち受けるポートは奪わない。"""
    _, r, detail = run("a.ps1", PORTS.replace("\n", "\r\n").encode(), seconds=60)
    shown = r.execution["stdout"].replace("\r\n", "\n")
    assert shown == "raw SENT\nfirst SENT\nlast PAGE\nself REFUSED\ntaken PAGE False\nown True\nheld 300 PAGE\n", detail
    flows = {(f["destination"], f["destination_port"]): f for f in r.network if f["protocol"] == "tcp"}
    (raw,) = [f for (_, port), f in flows.items() if port == 50123]
    assert raw["destination"].startswith("198.18.") and raw["sent_text"] == "SABLE_RAW", raw
    assert ("203.0.113.9", 1) in flows and flows["203.0.113.9", 65535]["http"][0]["uri"] == "/odd", flows.keys()
    assert r.coverage["record_check"]["status"] == "consistent", r.coverage["record_check"]


@pytest.mark.case("UNP-06", "L2")
def test_https_is_read_on_an_unusual_port(run):
    _, r, detail = run("a.bat", b"@curl.exe -s -d sable-body https://tls.example.invalid:50443/odd\r\n")
    assert "SABLE simulated response" in r.execution["stdout"], detail
    (web,) = [f for f in r.network if f["tls"] and f["destination_port"] == 50443]
    assert [(h["method"], h["uri"]) for h in web["http"]] == [("POST", "/odd")], detail
