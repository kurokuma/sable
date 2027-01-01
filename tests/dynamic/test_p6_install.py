"""T60-03: 配布用アーカイブからの導入、更新、巻き戻し、削除。一時的な場所だけを使う（SABLE_INSTALL=1）。"""

import json
import os
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

import pytest

from sable import __version__

ROOT = Path(__file__).resolve().parents[2]
real = pytest.mark.skipif(not os.environ.get("SABLE_INSTALL"), reason="DockerとKVMのある実機でのみ実行")


@pytest.fixture
def place():
    # 基底イメージをハードリンクで使うため、同じファイルシステムに置く
    with tempfile.TemporaryDirectory(dir=os.environ["SABLE_HOME"], prefix="install-test-") as d:
        yield Path(d)


def unpack(source, out):
    made = subprocess.run(["python3", "packaging/build.py", str(out)], cwd=source, check=True, capture_output=True)
    (archive,) = out.glob("*.tar.gz")
    assert archive.name in made.stdout.decode()
    subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=out, check=True)
    with tarfile.open(archive) as t:
        t.extractall(out, filter="data")
    (top,) = (p for p in out.iterdir() if p.is_dir())
    return archive, top


@real
@pytest.mark.case("T60-03", "L5")
def test_linux_x64(place):
    base = Path(os.environ["SABLE_HOME"]) / "base"
    data, prefix, command = place / "data", place / "opt", place / "bin/sable"
    (data / "base").mkdir(parents=True)
    for p in base.iterdir():
        os.link(p, data / "base" / p.name)
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("SABLE", "PYTHON"))}
    env = clean | {"SABLE_PREFIX": str(prefix), "SABLE_BIN": str(place / "bin"), "SABLE_HOME": str(data)}

    def run(*argv, ok=True):
        r = subprocess.run([str(a) for a in argv], env=env, capture_output=True, text=True, timeout=240, cwd="/")
        assert (r.returncode == 0) is ok, (argv, r.stdout[-2000:], r.stderr[-2000:])
        return r.stdout + r.stderr

    archive, first = unpack(ROOT, place / "one")
    assert archive.read_bytes() == unpack(ROOT, place / "two")[0].read_bytes()
    names = [p.name.lower() for p in first.rglob("*")]
    assert not [n for n in names if n.endswith((".esd", ".squashfs")) or n in ("vmlinuz", "initrd", "sable-runtime")]
    # DLLは、ソースから作った検体のほかは入れない
    assert {n for n in names if n.endswith(".dll")} == {f"f27.{a}.dll" for a in ("x64", "x86", "arm64")}

    page = first / "sable/web/static/app.js"
    good = page.read_bytes()
    page.write_bytes(good + b"\n")
    assert "一致しない" in run(first / "packaging/install.sh", "install", ok=False) and not prefix.exists()
    page.write_bytes(good)

    run(first / "packaging/install.sh", "install")
    health = json.loads(run(command, "health"))
    assert health["static_analysis"] and health["dynamic_analysis"], health
    run(command, "submit", "F00", "--variant", "x64", "--profile", "standard")
    (job,) = json.loads(run(command, "jobs"))
    assert job["state"] == "complete"

    newer = place / "source"
    shutil.copytree(first, newer)
    text = (newer / "pyproject.toml").read_text()
    (newer / "pyproject.toml").write_text(text.replace(f'version = "{__version__}"', 'version = "99.0.0"'))
    second = unpack(newer, place / "three")[1]
    assert "保存データの複製" in run(second / "packaging/install.sh", "install")
    assert os.readlink(prefix / "current") == "releases/99.0.0" and len(list((data / "backups").iterdir())) == 1
    assert [j["job_id"] for j in json.loads(run(command, "jobs"))] == [job["job_id"]]

    installer = second / "packaging/install.sh"
    run(installer, "rollback")
    assert os.readlink(prefix / "current") == f"releases/{__version__}" and json.loads(run(command, "verify"))["ok"]

    other = place / "bin/other"
    other.write_text("x")
    run(installer, "uninstall")
    assert not prefix.exists() and not command.exists() and other.exists() and (data / "store/sable.db").exists()
    run(installer, "uninstall", ok=False)
    (data / "mine.txt").write_text("x")
    run(installer, "install")
    run(installer, "uninstall", "--purge")
    assert [p.name for p in data.iterdir()] == ["mine.txt"] and (base / "base.json").exists()


@pytest.mark.case("T60-03", "L5")
def test_macos_arm64():
    pytest.skip("macOS ARM64のランナーは未実装")


@pytest.mark.case("T60-03", "L5")
def test_linux_arm64():
    pytest.skip("Linux ARM64のランナーは未実装")
