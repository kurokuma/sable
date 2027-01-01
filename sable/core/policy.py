"""動的実行の安全条件。一つでも確認できなければ実行しない（fail-closed）。"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Literal

from .models import Limits, Model, Profile


class PolicyViolation(Exception):
    def __init__(self, reasons: list[str]) -> None:
        super().__init__(" / ".join(reasons))
        self.reasons = reasons


class DriveSpec(Model):
    role: Literal["base", "fixture", "scratch"]
    path: str
    readonly: bool


class VMSpec(Model):
    """VM構成の宣言。危険な設定も表現できるようにし、check_spec が拒否する。"""

    qemu: str
    accel: str = "kvm"
    kernel: str
    initrd: str
    drives: list[DriveSpec] = []
    channel: str
    job_dir: str
    limits: Limits
    nics: list[str] = []
    host_shares: list[str] = []
    passthrough: list[str] = []
    selftest: bool = False


def check_spec(spec: VMSpec) -> list[str]:
    bad = []
    if spec.nics:
        bad.append("VMにネットワーク機器が設定されている")
    if spec.host_shares:
        bad.append("ホスト共有フォルダが設定されている")
    if spec.passthrough:
        bad.append("ホスト機器のパススルーが設定されている")
    if spec.accel != "kvm" and not (spec.selftest and spec.accel == "tcg"):
        bad.append("KVM以外での検体実行は許可しない")
    job = Path(spec.job_dir).resolve()
    roles = [d.role for d in spec.drives]
    if len(roles) != len(set(roles)):
        bad.append("ディスクの役割が重複している")
    if not spec.selftest and set(roles) != {"base", "fixture", "scratch"}:
        bad.append("検体実行に必要なディスク構成ではない")
    if spec.selftest and "base" in roles:
        bad.append("自己診断にWindowsイメージを接続してはならない")
    for d in spec.drives:
        path = Path(d.path)
        if d.role != "scratch" and not d.readonly:
            bad.append(f"{d.role}ディスクが書込み可能")
        if d.role != "base" and not path.resolve().is_relative_to(job):
            bad.append(f"{d.role}ディスクがジョブ専用領域の外にある")
        if path.is_symlink() or not path.is_file():
            bad.append(f"{d.role}ディスクが通常ファイルではない")
    if not Path(spec.channel).resolve().is_relative_to(job):
        bad.append("観測チャネルがジョブ専用領域の外にある")
    for value in [spec.qemu, spec.kernel, spec.initrd, spec.channel, *(d.path for d in spec.drives)]:
        # QEMUのオプション構文ではカンマが区切りになる
        if "," in value or "\n" in value:
            bad.append("パスに使用できない文字がある")
            break
    return bad


def check_host() -> list[str]:
    """検体を動かしてよいホストか。WSL2とコンテナは仕様上の対象外。"""
    if sys.platform != "linux":
        return ["このOSの実行ランナーは未実装"]
    bad = []
    if "microsoft" in Path("/proc/version").read_text().lower():
        bad.append("WSL2では動的実行しない")
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        bad.append("コンテナ内では動的実行しない")
    if os.geteuid() == 0:
        bad.append("管理者権限では動的実行しない")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        bad.append("/dev/kvmを使用できない")
    if os.sysconf("SC_PAGESIZE") != 4096:
        bad.append("4KBページではない")
    return bad


def check_points(profile: Profile, registered: list[str], requested: list[str] | None) -> list[str]:
    """観測する点を決める。選べるのは、そのfixtureに登録した公開関数だけ。

    番地の指定、停止、書換え、再実行などの制御は、どの形で頼まれても登録名に一致しないので拒否する。
    """
    if profile is not Profile.diagnostic:
        if requested:
            raise PolicyViolation([f"{profile}プロファイルでは観測点を使えない"])
        return []
    points = registered if requested is None else list(dict.fromkeys(requested))
    if outside := [p[:64] for p in points if p not in registered]:
        raise PolicyViolation([f"登録されていない観測点または制御: {', '.join(outside[:8])}"])
    return points
