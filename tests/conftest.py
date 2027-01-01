"""試験IDと結果の対応を results/*.json に残す（mock_malware_spec.md 8.2, 9.3）。"""

import json
import os
import platform
from datetime import UTC, datetime
from pathlib import Path

import pytest

from sable.core.fixtures import Allowlist
from sable.core.store import Store

ROOT = Path(__file__).resolve().parents[1]
results = {}


def pytest_configure(config):
    config.addinivalue_line("markers", "case(id, layer): 検証仕様の試験ID")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    report = (yield).get_result()
    marks = list(item.iter_markers("case"))
    if marks and (report.when == "call" or report.outcome != "passed"):
        report.user_properties += [("case", (m.args[0], m.args[1])) for m in marks]


def pytest_runtest_logreport(report):
    for key, value in report.user_properties:
        if key == "case":
            results.setdefault("/".join(value), []).append((report.nodeid, report.outcome))


def pytest_sessionfinish(session):
    target = os.environ.get("SABLE_RESULTS")
    if target and not hasattr(session.config, "workerinput"):
        build = ROOT / "fixtures/build/manifest.json"
        Path(target).write_text(json.dumps({
            "at": datetime.now(UTC).isoformat(), "platform": platform.platform(),
            "fixture_build": json.loads(build.read_text())["artifacts"] if build.exists() else None,
            "catalog_sha256": Allowlist(ROOT / "fixtures").digest,
            "cases": {k: {"tests": sorted(v), "status": "PASS" if all(o == "passed" for _, o in v) else
                          "SKIP" if all(o != "failed" for _, o in v) else "FAIL"} for k, v in sorted(results.items())},
        }, indent=1))  # fmt: skip


@pytest.fixture(scope="session")
def allow():
    return Allowlist(ROOT / "fixtures")


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "store")
    yield s
    s.close()
