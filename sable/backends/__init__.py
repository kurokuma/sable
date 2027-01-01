"""実行バックエンドの契約（spec.md 4.2）。"""

from __future__ import annotations

import threading
from collections.abc import Sequence
from typing import Any, Protocol

from ..core.fixtures import Resolved, Uploaded
from ..core.models import Capabilities, ExecutionResult, Limits


class Backend(Protocol):
    def capabilities(self) -> Capabilities: ...

    def recover(self) -> list[str]:
        """前回残ったVMと差分を片付ける。片付かなかったものの説明を返す。"""
        ...

    def preflight(self, sample: Resolved | Uploaded, limits: Limits) -> list[str]:
        """実行できない理由。空なら実行してよい。"""
        ...

    def execute(
        self,
        sample: Resolved | Uploaded,
        companions: list[Resolved],
        limits: Limits,
        cancel: threading.Event,
        points: Sequence[str] = (),
    ) -> ExecutionResult:
        """VMの作成から破棄確認までを一度で行う。"""
        ...

    def environment(self) -> dict[str, Any]: ...
