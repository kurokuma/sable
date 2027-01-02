"""fixture allowlist。ここに登録されたハッシュ以外は受け付けない。"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import Field, field_validator, model_validator

from .models import Limits, Model, Profile, Sha256

MAX_FIXTURE_BYTES = 1 << 20


Network = Literal["none", "mock", "simulated"]
"""VM内の通信相手。noneは相手なし、mockはF07専用の固定応答、simulatedはすべての宛先に答える模擬。どれもVMの外へは出ない。"""


class FixtureError(Exception):
    """照合に失敗した。理由は利用者に見せてよい文言にする。"""


class RequiredAction(Model):
    category: str
    action: str
    object_ref: str | None = None


class Expected(Model):
    exit_code: int | None = None
    stdout: str | None = None
    required_actions: list[RequiredAction] = []
    required_order: list[list[str]] = []
    must_not: list[str] = ["host_filesystem_write", "external_network", "out_of_scope_file_write"]
    cleanup: Literal["vm_destroyed", "not_applicable"] = "not_applicable"
    static: dict[str, Any] = {}


class DataFile(Model):
    path: str
    sha256: Sha256


class Fixture(Model):
    fixture_id: str = Field(pattern=r"^F\d{2}$")
    name: str
    fixture_kind: Literal["benign_pe", "static_data", "replay"]
    synthetic: Literal[True] = True
    source: list[str] = Field(min_length=1)
    """来歴。fixtures/ からの相対パスで、ビルドに使ったソースまたは生成器。"""
    arches: list[str] = []
    """PEのビルド対象。ハッシュはbuild manifestから引く。"""
    files: dict[str, DataFile] = {}
    """リポジトリに置く非実行データ。"""
    profiles: list[Profile] = [Profile.static]
    limits: Limits = Limits()
    companions: list[str] = []
    points: list[Literal["sable_point_begin", "sable_point_value", "sable_point_end"]] = []
    """diagnosticで観測してよい公開関数。"""
    expected: Expected = Expected()

    @model_validator(mode="after")
    def _shape(self) -> Fixture:
        if self.fixture_kind == "benign_pe":
            if self.files or not self.arches:
                raise ValueError("PEはarchesだけを持つ。ハッシュはbuild manifestが持つ")
        elif self.arches or not self.files:
            raise ValueError("データfixtureにはfilesだけが必要")
        elif any(p.dynamic for p in self.profiles):
            raise ValueError("非PE fixtureは動的実行できない")
        if bool(self.points) != (Profile.diagnostic in self.profiles):
            raise ValueError("diagnosticと観測点は対で登録する")
        return self

    @property
    def variants(self) -> list[str]:
        return self.arches or list(self.files)


class Catalog(Model):
    schema_version: Literal["1.0"]
    fixtures: list[Fixture]

    @model_validator(mode="after")
    def _unique(self) -> Catalog:
        ids = [f.fixture_id for f in self.fixtures]
        if len(ids) != len(set(ids)):
            raise ValueError("fixture_idが重複している")
        return self


class BuiltFile(Model):
    file: str
    sha256: Sha256
    size: int
    arch: str


class BuildManifest(Model):
    schema_version: Literal["1.0"]
    toolchain: str
    flags: list[str]
    sources: dict[str, Sha256]
    artifacts: dict[str, BuiltFile]


class Resolved(Model):
    fixture: Fixture
    variant: str
    path: Path
    sha256: Sha256
    size: int

    @property
    def kind(self) -> str:
        return self.fixture.fixture_kind

    @property
    def name(self) -> str:
        return self.fixture.name

    @property
    def limits(self) -> Limits:
        return self.fixture.limits

    @property
    def profiles(self) -> list[Profile]:
        return self.fixture.profiles

    ordinal: int = 1
    """DLLのとき、rundll32に呼ばせる関数の番号。"""

    @property
    def library(self) -> bool:
        return self.path.suffix == ".dll"

    @property
    def guest_name(self) -> str:
        return f"{self.fixture.fixture_id}{self.path.suffix}"

    @property
    def points(self) -> Sequence[str]:
        return self.fixture.points

    @property
    def network(self) -> Network:
        return {"F07": "mock", "F25": "simulated"}.get(self.fixture.fixture_id, "none")  # type: ignore[return-value]

    def read(self) -> bytes:
        """照合した内容そのものを返す。確認後の差替えを避けるため読込みは一度だけ。"""
        return _read_verified(self.path, self.sha256)


class RunOptions(Model):
    """投入した検体を、VMでどう動かすか。"""

    arguments: Annotated[str, Field(max_length=2048)] = ""
    """コマンドラインの引数。空白で区切り、空白を含む語は二重引用符で囲む。"""
    entry: Annotated[str, Field(max_length=512)] = ""
    """DLLで呼ぶ関数の名前か、#番号。空なら自動で選ぶ。"""
    seconds: Annotated[int, Field(ge=5, le=60)] = 60

    @field_validator("arguments")
    @classmethod
    def _plain(cls, value: str) -> str:
        if any(ord(c) < 32 or 0xD800 <= ord(c) < 0xE000 for c in value):
            raise ValueError("引数に使えない文字がある")
        if value.count('"') % 2:
            raise ValueError("引数の二重引用符が閉じていない")
        words = split(value)
        if len(words) > 24 or sum(len(w.encode()) + 1 for w in words) > 4096:  # ゲストのinitの上限
            raise ValueError("引数が長すぎる")
        return value

    @property
    def words(self) -> list[str]:
        return split(self.arguments)


def split(line: str) -> list[str]:
    return [w.replace('"', "") for w in re.findall(r'(?:[^\s"]|"[^"]*")+', line)]


# 拡張子で決める。中身がPEなら、名前にかかわらずプログラムとして扱う
SCRIPTS = {".bat": "cmd.exe", ".cmd": "cmd.exe", ".js": "cscript.exe", ".jse": "cscript.exe", ".vbs": "cscript.exe",
           ".vbe": "cscript.exe", ".wsf": "cscript.exe", ".ps1": "powershell.exe"}  # fmt: skip


def script(name: str, data: bytes) -> str | None:
    """スクリプトの拡張子。スクリプトでなければNone。"""
    suffix = name[name.rfind(".") :].lower()
    return suffix if suffix in SCRIPTS and data[:2] != b"MZ" else None


UPLOAD = "UPLOAD"  # fixture_idの形式に合わないので、allowlistに登録されることはない
MAX_UPLOAD_BYTES = 32 << 20


class Uploaded:
    """利用者が投入した検体。中身は信用しない。

    run は、利用者がこの一件の実行を求めた時の指定。これだけでは実行せず、機器の承認を Controller が別に確かめる。
    """

    kind = "upload"
    ordinal = 1
    network: Network = "simulated"
    points: Sequence[str] = ()

    def __init__(
        self,
        name: str,
        data: bytes,
        source: Literal["upload", "archive", "url"],
        origin: str = "",
        run: RunOptions | None = None,
    ) -> None:
        execute = run is not None
        self.execute, self.run = execute, run or RunOptions()
        suffix = script(name, data) if execute else None
        self.script_host = SCRIPTS[suffix] if suffix else None
        self.library = bool(execute and is_library(data))
        self.guest_name = f"sample{suffix or ('.dll' if self.library else '.exe')}"
        self.variant = "x64" if suffix else machine(data) or "file" if execute else "file"
        self.profiles = [Profile.static, Profile.standard] if execute else [Profile.static]
        self.limits = Limits(max_artifacts=64, wall_timeout_seconds=self.run.seconds)
        self.name, self.source, self.origin = name[:512], source, origin[:4096]
        self.sha256, self.size = sha256(data), len(data)
        self._data = data

    def read(self) -> bytes:
        return self._data


def _headers(data: bytes) -> bytes:
    """PEヘッダーの先頭。署名がなければ空。"""
    at = int.from_bytes(data[60:64], "little")
    head = data[at : at + 94]
    return head if data[:2] == b"MZ" and len(head) == 94 and head[:4] == b"PE\0\0" else b""


def machine(data: bytes) -> Literal["x64", "x86"] | None:
    """実行できる種類。CPUの種類と、PE32+かPE32かが合うものだけ。"""
    head = _headers(data)
    if head[4:6] == b"\x64\x86" and head[24:26] == b"\x0b\x02":
        return "x64"
    return "x86" if head[4:6] == b"\x4c\x01" and head[24:26] == b"\x0b\x01" else None


def is_library(data: bytes) -> bool:
    return bool(int.from_bytes(_headers(data)[22:24], "little") & 0x2000)


def file_type(data: bytes, name: str = "") -> str:
    """一覧で見分けるための種類。"""
    if head := _headers(data):
        cpu = machine(data) or {b"\x64\xaa": "ARM64"}.get(head[4:6])
        native = int.from_bytes(head[92:94], "little") == 1
        return ("ドライバー" if native else "DLL" if is_library(data) else "EXE") + (f"（{cpu}）" if cpu else "")
    if suffix := script(name, data):
        return f"スクリプト（{suffix[1:]}）"
    return "ZIP" if data[:4] == b"PK\x03\x04" else "PDF" if data[:5] == b"%PDF-" else "その他"


def why_not_runnable(data: bytes, name: str = "") -> str | None:
    """VMで実行できる形か。動くことの保証ではなく、明らかに動かないものを先に断る。"""
    if script(name, data):
        return None
    if data[:2] != b"MZ" or len(data) < 64:
        return "Windowsの実行ファイル（PE）でも、対応しているスクリプトでもない"
    if not (head := _headers(data)):
        return "PEヘッダーが壊れている"
    if not machine(data):
        return "x64版でもx86版でもない。ARM64版などの実行には対応していない"
    if int.from_bytes(head[92:94], "little") == 1:  # IMAGE_SUBSYSTEM_NATIVE
        return "ドライバーなど、Windowsの内部で動くプログラムの実行には対応していない"
    return None


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_digest(data: bytes) -> str:
    """改行コードの差（WindowsとLinuxのcheckout）で来歴が変わらないようにする。"""
    return sha256(data.replace(b"\r\n", b"\n"))


def _read_verified(path: Path, digest: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise FixtureError(f"fixtureがない、または通常ファイルではない: {path.name}")
    with path.open("rb") as f:
        data = f.read(MAX_FIXTURE_BYTES + 1)
    if len(data) > MAX_FIXTURE_BYTES:
        raise FixtureError("fixtureのサイズ上限を超えている")
    if sha256(data) != digest:
        raise FixtureError("fixtureのハッシュが登録値と一致しない")
    return data


class Allowlist:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        catalog_path = self.root / "manifests" / "fixture_catalog.yaml"
        raw = catalog_path.read_bytes()
        self.digest = source_digest(raw)
        self.catalog = Catalog.model_validate(yaml.safe_load(raw))
        self.by_id = {f.fixture_id: f for f in self.catalog.fixtures}
        build = self.root / "build" / "manifest.json"
        self.build = BuildManifest.model_validate(json.loads(build.read_bytes())) if build.is_file() else None

    def _inside(self, relative: str) -> Path:
        path = self.root / relative
        if not path.resolve().is_relative_to(self.root):
            raise FixtureError("fixtureディレクトリの外を参照している")
        return path

    def resolve(self, fixture_id: str, variant: str | None = None) -> Resolved:
        fixture = self.by_id.get(fixture_id)
        if fixture is None:
            raise FixtureError(f"未登録のfixture: {fixture_id}")
        variant = variant or fixture.variants[0]
        if variant not in fixture.variants:
            raise FixtureError(f"{fixture_id}に{variant}版はない")
        if fixture.fixture_kind != "benign_pe":
            entry = fixture.files[variant]
            path, digest = self._inside(entry.path), entry.sha256
        else:
            if self.build is None:
                raise FixtureError("build manifestがない。fixtures/build.pyでビルドする")
            self._check_sources(fixture)
            built = self.build.artifacts.get(f"{fixture_id}:{variant}")
            if built is None or built.arch != variant:
                raise FixtureError(f"{fixture_id}:{variant}のビルド来歴がない")
            path, digest = self._inside("build/" + built.file), built.sha256
        size = len(_read_verified(path, digest))
        return Resolved(fixture=fixture, variant=variant, path=path, sha256=digest, size=size)

    def _check_sources(self, fixture: Fixture) -> None:
        """現在のソースから作られたビルドか。古い成果物や別ソースを弾く。"""
        assert self.build is not None
        for name in fixture.source:
            recorded = self.build.sources.get(name)
            if recorded is None or source_digest(self._inside(name).read_bytes()) != recorded:
                raise FixtureError(f"ソースとbuild manifestが一致しない: {name}")

    def lookup_sha256(self, digest: str) -> Resolved:
        for fixture in self.catalog.fixtures:
            for variant in fixture.variants:
                try:
                    found = self.resolve(fixture.fixture_id, variant)
                except FixtureError:
                    continue
                if found.sha256 == digest:
                    return found
        raise FixtureError("未登録のハッシュ。任意バイナリは受け付けない")
