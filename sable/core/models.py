"""正規データモデル。イベントとレポートの唯一の基準（spec.md 7章）。"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "1.0"
MAX_TEXT = 4096

Text = Annotated[str, Field(max_length=MAX_TEXT)]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


def utcnow() -> datetime:
    return datetime.now(UTC)


def new_id() -> str:
    return uuid4().hex


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid")


class JobState(StrEnum):
    accepted = "accepted"
    validating = "validating"
    queued = "queued"
    running = "running"
    processing = "processing"
    reporting = "reporting"
    complete = "complete"
    rejected = "rejected"
    failed = "failed"
    timed_out = "timed_out"
    cancelled = "cancelled"
    partial = "partial"


TERMINAL = frozenset(
    {JobState.complete, JobState.rejected, JobState.failed, JobState.timed_out, JobState.cancelled, JobState.partial}
)
_ABORT = {JobState.failed, JobState.cancelled}
TRANSITIONS: dict[JobState, set[JobState]] = {
    JobState.accepted: {JobState.validating} | _ABORT,
    JobState.validating: {JobState.queued, JobState.rejected} | _ABORT,
    # 静的解析だけのジョブは running を経由しない
    JobState.queued: {JobState.running, JobState.processing, JobState.rejected} | _ABORT,
    JobState.running: {JobState.processing, JobState.timed_out} | _ABORT,
    JobState.processing: {JobState.reporting, JobState.timed_out} | _ABORT,
    JobState.reporting: {JobState.complete, JobState.partial, JobState.timed_out} | _ABORT,
} | {s: set() for s in TERMINAL}


class Profile(StrEnum):
    static = "static"
    standard = "standard"
    diagnostic = "diagnostic"

    @property
    def dynamic(self) -> bool:
        return self is not Profile.static


class Availability(StrEnum):
    supported = "supported"
    partial = "partial"
    unsupported = "unsupported"
    not_tested = "not_tested"


class Origin(StrEnum):
    direct_nt = "direct_nt"
    direct_api = "direct_api"
    runner = "runner"
    debugger = "debugger"
    pcap = "pcap"
    parser = "parser"
    fixture_replay = "fixture_replay"


class Basis(StrEnum):
    observed = "observed"
    derived = "derived"
    inferred = "inferred"
    synthetic = "synthetic"


class Limits(Model):
    wall_timeout_seconds: int = Field(default=60, ge=1, le=300)
    # ちょうど2048MBのmicrovmではゲストカーネルの展開が必ず失敗する（QEMU 8.2と10.0で確認）
    memory_mib: int = Field(default=2032, ge=128, le=2032)
    vcpus: int = Field(default=2, ge=1, le=4)
    scratch_mib: int = Field(default=2048, ge=16, le=8192)
    max_processes: int = Field(default=256, ge=8, le=1024)
    max_log_bytes: int = Field(default=68 << 20, ge=1024, le=72 << 20)
    max_artifacts: int = Field(default=32, ge=0, le=256)
    max_artifact_bytes: int = Field(default=8 << 20, ge=0, le=64 << 20)


class Capabilities(Model):
    """spec.md 4.2。機能は既定で unsupported。実証した分だけ引き上げる。"""

    backend: str
    backend_version: str
    guest_image_id: str | None = None
    platform: str
    cpu_translation: str = "none"
    architectures: list[str] = []
    static: Availability = Availability.unsupported
    nt_events: Availability = Availability.unsupported
    win32_api_events: Availability = Availability.unsupported
    process: Availability = Availability.unsupported
    registry: Availability = Availability.unsupported
    file: Availability = Availability.unsupported
    network: Availability = Availability.unsupported
    memory_read: Availability = Availability.unsupported
    debugger_observation: Availability = Availability.unsupported
    advanced_unpacking: Availability = Availability.unsupported
    screenshot: Availability = Availability.unsupported
    interactive_view: Availability = Availability.unsupported
    limitations: list[Text] = []


class Subject(Model):
    process_id: int | None = Field(default=None, ge=0)
    thread_id: int | None = Field(default=None, ge=0)
    parent_ref: int | None = Field(default=None, ge=0)
    process_name: Text | None = None


class Event(Model):
    event_id: str = Field(default_factory=new_id, max_length=64)
    job_id: str = Field(max_length=64)
    schema_version: Literal["1.0"] = "1.0"
    timestamp_utc: datetime | None = None
    monotonic_ns: int | None = Field(default=None, ge=0)
    seq: int = Field(ge=0)
    origin: Origin
    subject: Subject = Subject()
    category: Literal["process", "thread", "file", "registry", "network", "ipc", "memory", "system", "debug", "runner"]
    action: Annotated[str, Field(max_length=128)]
    outcome: Literal["success", "denied", "failed", "unobserved", "unknown"] = "unknown"
    parameters: dict[Annotated[str, Field(max_length=128)], Text | int | bool | None] = Field(
        default_factory=dict, max_length=32
    )
    evidence_refs: list[Annotated[str, Field(max_length=256)]] = Field(default_factory=list, max_length=32)
    observed_or_inferred: Basis
    backend: str | None = None
    coverage: Literal["full", "partial", "unknown"] = "unknown"

    def model_post_init(self, _: Any) -> None:
        # 再生データを実測として通さない（mock_malware_spec.md 9.2）
        if (self.origin is Origin.fixture_replay) != (self.observed_or_inferred is Basis.synthetic):
            raise ValueError("fixture_replay と synthetic は必ず対で使う")


class Artifact(Model):
    artifact_id: str = Field(default_factory=new_id)
    job_id: str
    sha256: Sha256
    size: int = Field(ge=0)
    kind: Annotated[str, Field(max_length=64)]
    name: Text = ""
    parent_sha256: Sha256 | None = None
    method: Text = ""
    basis: Basis = Basis.derived
    source_offset: int | None = None
    evidence_refs: list[Text] = []
    """根拠となるイベントや、記録の位置。"""


class Screenshot(Model):
    """実行中の画面。画像は同じsha256の派生物として保存する。"""

    sha256: Sha256
    width: int
    height: int
    monotonic_ns: int = Field(ge=0)
    timestamp_utc: datetime | None = None


class ConfigRecord(Model):
    parser_id: str
    parser_version: str
    status: Literal["ok", "partial", "not_found", "unsupported", "error", "timeout", "duplicate"]
    source_sha256: Sha256
    input_range: tuple[int, int] | None = None
    reason: Text = ""
    synthetic: bool = False
    family_candidate: Text | None = None
    CNCs: list[Text] = Field(default_factory=list, max_length=256)
    campaign: Text | None = None
    botnet: Text | None = None
    version: Text | None = None
    mutex: Text | None = None
    user_agent: Text | None = None
    build: Text | None = None
    extra: dict[str, Text | int | bool | None] = Field(default_factory=dict, max_length=64)
    evidence_refs: list[str] = []


class RuleMatch(Model):
    engine: Literal["yara", "capa", "signature", "cape", "suricata"]
    rule: Text
    status: Literal["match", "no_match", "partial", "unknown", "unsupported"] = "match"
    description: Text = ""
    evidence_refs: list[Text] = []
    attack: list[Text] = []
    synthetic: bool = False
    reason: Text = ""


class AttackMapping(Model):
    technique: Annotated[str, Field(pattern=r"^T\d{4}(\.\d{3})?$")]
    source_rule: Text
    evidence_refs: list[Text] = Field(min_length=1)
    condition: Text
    synthetic: bool


class IOCCandidate(Model):
    type: Literal["url", "domain", "ipv4", "user_agent", "mutex"]
    value: Text
    basis: Literal["string", "config", "observed", "replay"]
    """replay は合成パケットから読んだもの。実行して観測したもの（observed）と混ぜない。"""
    sources: list[Text] = Field(min_length=1)
    synthetic: bool


class Problem(Model):
    component: Text
    kind: Literal["unsupported", "error", "timeout", "limit", "policy", "safety"]
    message: Text


class Cleanup(Model):
    status: Literal["vm_destroyed", "not_started", "failed"]
    detail: Text = ""


class ExecutionResult(Model):
    """runnerが返す実行結果。exit_code はゲスト申告値であり信頼しない。"""

    started: bool
    stop_reason: Literal["exited", "timeout", "cancelled", "runner_error", "limit", "not_started"]
    exit_code: int | None = None
    stdout: bytes = b""
    stderr: bytes = b""
    trace: bytes = b""
    events: bytes = b""
    pcap: bytes = b""
    screen: bytes = b""
    files: bytes = b""
    memory: bytes = b""
    scripts: bytes = b""
    apis: bytes = b""
    clock_start: tuple[int, int] | None = None
    """ゲストの単調時計と実時刻 (ns)。"""
    clock_end: tuple[int, int] | None = None
    packets_lost: int = 0
    truncated: bool = False
    dropped_frames: int = 0
    cut: list[str] = []
    """ゲストが、種類ごとの上限で途中から捨てた記録。ほかの種類の記録は続いている。"""
    vm_start_ms: int | None = None
    metrics: dict[str, int] = {}
    """ホスト側で測った値。実行時間、破棄時間、QEMUの最大RSSとCPU時間。"""
    cleanup: Cleanup


class Job(Model):
    job_id: str = Field(default_factory=new_id)
    fixture_id: str
    """登録済みfixtureのID。投入された検体では UPLOAD。"""
    variant: str
    name: Text = ""
    source: Literal["fixture", "upload", "archive", "url"] = "fixture"
    sample_sha256: Sha256
    file_type: Text = ""
    """EXE、DLL、スクリプトなど。0.8.0より前の解析では空。"""
    profile: Profile
    points: list[Text] = []
    """diagnosticで観測する、登録済みの公開関数。"""
    state: JobState = JobState.accepted
    reason: Text = ""
    created: datetime = Field(default_factory=utcnow)
    updated: datetime = Field(default_factory=utcnow)


class Report(Model):
    schema_version: Literal["1.0"] = "1.0"
    fixture_mode: bool = True
    """登録済みの合成データか。利用者が投入した検体では偽。"""
    job: Job
    sample: dict[str, Any]
    engine_versions: dict[str, str]
    environment: dict[str, Any]
    policy: dict[str, Any]
    static: dict[str, Any] = {}
    behavior: list[Event] = []
    execution: dict[str, Any] | None = None
    network: list[dict[str, Any]] = []
    screenshots: list[Screenshot] = []
    memory: list[dict[str, Any]] = []
    """プロセスごとの、保存したメモリの範囲。内容は派生物にある。"""
    debug: list[dict[str, Any]] = []
    """観測点に着いた順の記録。"""
    scripts: list[dict[str, Any]] = []
    """スクリプトや.NETが、実行の直前に検査へ渡した内容。全文は派生物にある。"""
    imports: list[dict[str, Any]] = []
    """実行後のメモリから戻した、関数の番地の表。直したPEは派生物にある。"""
    artifacts: list[Artifact] = []
    configs: list[ConfigRecord] = []
    matches: list[RuleMatch] = []
    attack_mapping: list[AttackMapping] = []
    ioc_candidates: list[IOCCandidate] = []
    coverage: dict[str, Any] = {}
    errors: list[Problem] = []
    evidence_index: dict[str, str] = {}
    verdict: Literal["not_assessed"] = "not_assessed"
