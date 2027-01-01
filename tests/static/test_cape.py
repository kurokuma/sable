"""CAPE-parsersとCAPEのYARAルールの取り込み。

検体は、ルールとパーサーが探す並びだけをここで組み立てた無害なデータ。実行できるコードは持たず、接続先は .invalid だけ。
実際の検体での抽出率を示すものではない。
"""

import base64
import json
import os
import struct
from concurrent.futures import ThreadPoolExecutor

import pytest

from sable.core.models import JobState, Profile
from sable.plugins import cape
from sable.processing.memory import HEAD, MAGIC, PIECE
from sable.processing.pipeline import process
from sable.processing.run import analyze

engine = pytest.mark.skipif(
    not cape.parsers() or not os.environ.get("SABLE_CAPE_RULES"), reason="CAPE-parsersとルールが入っていない"
)


def spark(host="c2.example.invalid"):
    from Cryptodome.Cipher import AES
    from Cryptodome.Util import Counter

    key, iv = bytes(range(16)), bytes(range(16, 32))
    plain = json.dumps({"secure": True, "host": host, "port": 8443, "path": "/fixture", "uuid": "00", "key": "00"})
    counter = Counter.new(128, initial_value=int.from_bytes(iv, "big"))
    secret = AES.new(key, mode=AES.MODE_CTR, counter=counter).encrypt(plain.encode())
    config = (struct.pack(">H", len(secret) + 32) + key + iv + secret).ljust(0x180, b"\x19")
    words = b"/client/common\0/client/config\0/client/core\0TERMINAL_INIT\0FILES_LIST\0DESKTOP_INIT\0"
    return b"SABLE harmless synthetic data\0" + words + config + b"DXGI_ERROR_DRIVER_INTERNAL\0"


def azorult(url=b"http://azor.example.invalid/gate", address=0x401000):
    """入口も実行属性もないPE。並びはデータとして置くだけ。"""
    base = 0x400000
    rule = bytes.fromhex(
        "C7073C0000008D458089470 4C74708200000008D8580FEFFFF894710C74714000100008D8500FEFFFF89471C"
        "C74720800000008D8580FDFFFF894724C74728800000008D8580F5FFFF89472CC74730000800008D8580F1FFFF"
        "894734C747380004000057680000 0090".replace(" ", "")
    )
    text = b'SELECT DATETIME( ((visits.visit_time/1000000)-11644473600),"unixepoch")\0'
    call = bytes.fromhex("6A006A006A006A0068 00000000 FF55F08BD8C74710") + struct.pack("<I", address)
    call += bytes.fromhex("90C745B0C0C62D006A048D45B0506A0653FF55D4")
    body = (url.ljust(64, b"\0") + rule + text + call).ljust(0x400, b"\0")
    dos = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40)
    coff = b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x102)
    optional = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 0, 0, 0, 0x400, 0, 0, 0x1000, 0x1000, base, 0x1000,
                           0x200, 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0, 0, 0, 0, 0, 0, 16)  # fmt: skip
    section = b".data\0\0\0" + struct.pack("<IIIIIIHHI", 0x400, 0x1000, 0x400, 0x200, 0, 0, 0, 0, 0x40000040)
    return (dos + coff + optional + bytes(128) + section).ljust(0x200, b"\0") + body


def aurora():
    fields = '{"BuildID":"fixture","MD5Hash":"","IP":"192.0.2.10","Username":""}'
    marks = [b"\\User Data\\Local State", b"\\\\Opera Stable\\\\Local State", b"Reconnect 1", b"@ftmone", b"^user^",
             b"wmic path win32_VideoController get name", b"\\AppData\\Roaming\\Telegram Desktop\\tdata",
             b"C:\\Windows.old\\Users\\", b"ScreenShot", b"Crypto"]  # fmt: skip
    return b"MZ harmless synthetic data\0" + b"\0".join(marks) + b"\0" + base64.b64encode(fields.encode()) + b"&\0"


def analyzed(data, kind="upload"):
    return process(kind, "0" * 32, data, lambda: False)


def found(r):
    return [c for c in r.configs if c.parser_id.startswith("cape")]


@engine
@pytest.mark.case("CAPE-01", "L1")
def test_every_parser_loads_inside_the_worker():
    """上流の全パーサーが、ソケットもファイルも使えない制限の中で読み込め、関係のないデータから設定を作らない。"""
    names = sorted(cape.parsers())
    assert len(names) >= 60
    with ThreadPoolExecutor(4) as pool:
        out = dict(zip(names, pool.map(lambda n: analyze("cape", b"SABLE harmless data " * 50, n), names), strict=True))
    assert {n: o.message for n, o in out.items() if o.status != "ok"} == {}
    assert {n: o.result for n, o in out.items() if o.result["fields"]} == {}


@engine
@pytest.mark.case("CAPE-02", "L1")
@pytest.mark.parametrize("data,parser,cnc,more,ioc", [
    (spark, "cape:SparkRAT", "https://c2.example.invalid:8443/fixture", {"extra": {"raw.port": "8443"}},
     ("domain", "c2.example.invalid")),
    (azorult, "cape:Azorult", "http://azor.example.invalid/gate", {}, ("domain", "azor.example.invalid")),
    (aurora, "cape:AuroraStealer", "tcp://192.0.2.10", {"build": "fixture"}, ("ipv4", "192.0.2.10")),
])  # fmt: skip
def test_family_and_config_are_extracted(data, parser, cnc, more, ioc):
    r = analyzed(data())
    (c,) = found(r)
    assert (c.parser_id, c.status, c.CNCs) == (parser, "ok", [cnc]), c
    assert c.family_candidate == parser.removeprefix("cape:") and c.parser_version == cape.version()
    assert (c.extra | {}).items() >= more.get("extra", {}).items() and c.build == more.get("build")
    assert c.evidence_refs and not c.synthetic  # 投入した検体の値は、架空のデータとは示さない
    assert ioc in {(i.type, i.value) for i in r.iocs if i.basis == "config"}
    assert any(m.engine == "yara" and m.description.startswith("CAPE: ") and not m.synthetic for m in r.matches)
    assert r.engines["cape_parsers"] == cape.version() and r.coverage["cape"]["yara_files"] > 100


@engine
@pytest.mark.case("CAPE-03", "L1")
def test_known_family_without_a_readable_config():
    """ファミリーの特徴はあるが、設定が壊れているか、ない。作り上げずに、なかったと示す。"""
    (c,) = found(analyzed(azorult(b"")))
    assert (c.parser_id, c.status, c.CNCs) == ("cape:Azorult", "not_found", []) and c.reason
    (c,) = found(analyzed(azorult(address=0x7FFFFFF0)))  # ファイルの外を指す番地
    assert c.status in ("not_found", "error") and not c.CNCs
    data = spark()
    at = data.index(b"DXGI_ERROR") - 0x180 + 40
    (c,) = found(analyzed(data[:at] + bytes(8) + data[at + 8 :]))
    assert c.status == "not_found" and "decryption failed" in c.reason


@engine
@pytest.mark.case("CAPE-04", "L1")
def test_fixtures_match_no_real_family(allow):
    for fid, variant in (
        ("F00", "x64"),
        ("F01", "x64"),
        ("F02", "x64"),
        ("F04", "x64"),
        ("F07", "x64"),
        ("F13", "x64"),
    ):
        o = analyze("yara", allow.resolve(fid, variant).read())
        assert o.result["cape_rules"] > 100 and not [m["rule"] for m in o.result["matches"] if m["cape"]], fid


@engine
@pytest.mark.case("CAPE-05", "L1")
def test_config_in_process_memory():
    """メモリでは、ルールが当たった領域だけをパーサーへ渡す。"""
    pieces = [(0x10000, b"SABLE nothing here" * 8), (0x20000, spark("memory.example.invalid"))]
    dump = HEAD.pack(MAGIC, 1, 77)
    for address, body in pieces:
        dump += PIECE.pack(address, address, 1, len(body), 4, 0x20000, 1) + body
    r = analyzed(dump + PIECE.pack(0, 0, 0, 0, 0, 0, 1))
    (c,) = found(r)
    assert c.status == "ok" and c.CNCs == ["https://memory.example.invalid:8443/fixture"]
    start = r.memory[0]["pieces"][1]["offset"]
    assert all(int(ref.split("@")[1].split("+")[0]) >= start for ref in c.evidence_refs)


@pytest.mark.case("CAPE-06", "L0")
def test_free_form_results_are_normalized():
    fields, cut = cape.normalize("X", {
        "CNCs": [b"a.invalid:1", "a.invalid:1", "b.invalid", ""], "mutex": ["m1", "m2"], "version": 3, "campaign": "",
        "cryptokey": b"\xff\x00", "raw": {"deep": {"n": {"x": 1}}, "flag": False, "none": None},
    })  # fmt: skip
    assert fields == {
        "family_candidate": "X", "CNCs": ["a.invalid:1", "b.invalid"], "mutex": '["m1", "m2"]', "version": "3",
        "extra": {"cryptokey": "ff00", "raw.deep.n": '{"x": 1}', "raw.flag": False},
    } and not cut  # fmt: skip
    fields, cut = cape.normalize("X", {"CNCs": [f"{n}.invalid" for n in range(300)], "a": "x" * 5000}
                                 | {f"k{n}": n for n in range(100)})  # fmt: skip
    assert len(fields["CNCs"]) == 256 and len(fields["extra"]) == 64 and len(fields["extra"]["a"]) == 4096
    assert any("CNCs" in c for c in cut) and any("省いた" in c for c in cut)
    for nothing in (None, {}, [], {"CNCs": []}, {"raw": {}}, "text"):
        assert cape.normalize("X", nothing) == ({}, [])
    assert cape.key(cape.family("BumbleBee Loader")) == cape.key("Bumble_Bee") == "bumblebee"


@pytest.mark.case("CAPE-06", "L0")
def test_family_without_a_parser_is_reported(monkeypatch):
    from sable.processing import pipeline

    hit = {"rule": "R", "fixture": False, "cape": True, "cape_type": "Nowhere Payload", "description": "",
           "strings": [{"id": "$a", "offset": 2, "length": 3}]}  # fmt: skip
    monkeypatch.setattr(cape, "parsers", lambda: {"other": ("core", "Other")})
    r = pipeline.Result()
    pipeline.cape_configs(b"data", "0" * 64, [hit], r)
    assert (r.configs[0].status, r.configs[0].family_candidate) == ("unsupported", None)
    assert "Nowhere" in r.configs[0].reason
    for value, kind, name in (("tcp://h.example.invalid:80", "domain", "h.example.invalid"),
                              ("h.example.invalid:8080", "domain", "h.example.invalid"),
                              ("192.0.2.1:80", "ipv4", "192.0.2.1")):  # fmt: skip
        assert [(i.type, i.value) for i in pipeline.cnc_iocs(value, "r")] == [(kind, name)]
    assert pipeline.cnc_iocs("not a host", "r") == []


@engine
@pytest.mark.case("CAPE-02", "L1")
def test_upload_report_end_to_end(allow, store):
    from sable.core.controller import Controller

    c = Controller(store, allow)
    try:
        (job,) = c.submit_bytes("sample.bin", spark())
        job = c.wait(job.job_id, 60)
        assert job.state in (JobState.complete, JobState.partial) and job.profile is Profile.static
        assert found(store.get_report(job.job_id))[0].CNCs
    finally:
        c.close()
