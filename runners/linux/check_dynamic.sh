#!/usr/bin/env bash
# 実機でP0、P2〜P6のL2/L5試験を行い、ゲートを判定する。check_host.sh と prepare_windows.sh の後に使う。
set -uo pipefail
cd "$(dirname "$0")/../.."
export SABLE_HOME=${SABLE_HOME:-$PWD/.sable} PYTHONPATH=$PWD PYTHONDONTWRITEBYTECODE=1
export SABLE_CAPA_RULES=$SABLE_HOME/rules/capa SABLE_CAPE_RULES=$SABLE_HOME/rules/cape
export SABLE_CAPE_SIGNATURES=$SABLE_HOME/rules/cape-signatures
export SABLE_GUEST_DIR=$SABLE_HOME/guest PATH=$SABLE_HOME/venv/bin:$PATH
[ -f "$SABLE_HOME/base/base.json" ] || { echo "基底イメージがない。prepare_windows.sh を先に実行する"; exit 1; }
mkdir -p results/data; rm -f results/{dynamic,install,performance-case}.json
cat "$SABLE_HOME/base/base.json"
ls -l "$SABLE_HOME/base"
code=0
echo "== 実行の記録 (F00)"
diag=$(mktemp -d /tmp/sable.XXXX); trap 'rm -rf "$diag"' EXIT
timeout 90 python3 - "$diag" <<'P' || code=1
import os, sys, threading
from pathlib import Path
from sable.backends.pocketnt import PocketNT
from sable.core.fixtures import Allowlist
home = Path(os.environ["SABLE_HOME"])
backend, allow = PocketNT(Path(sys.argv[1]), home / "guest", home / "base"), Allowlist(Path("fixtures"))
sample = allow.resolve("F00", "x64")
if bad := backend.preflight(sample, sample.fixture.limits):
    raise SystemExit(f"拒否: {bad}")
r = backend.execute(sample, [], sample.fixture.limits, threading.Event())
print(r.model_dump(exclude={"stdout", "stderr", "trace"}))
print("stdout", r.stdout[:500], "\nstderr", r.stderr[-1500:].decode("utf-8", "replace"))
lines = r.trace.decode("utf-8", "replace").splitlines()
print("trace", len(r.trace), "bytes", len(lines), "lines")
print("\n".join(x[:200] for x in lines[:8] + ["..."] + lines[-12:]))
P
# VMの時間判定に触れない試験だけを、L2と同時に動かす
(docker build -q -f packaging/dev/Dockerfile --target network -t sable-network . > /dev/null &&
  ./dev.sh network sh -c 'SABLE_RESULTS=/tmp/r.json python -m pytest -q -p no:cacheprovider tests/replay/test_p3_network.py >&2; code=$?; cat /tmp/r.json; exit $code' \
  > results/network.json 2> results/network.log) & network=$!
echo "== L2/L5"
SABLE_L2=1 SABLE_RESULTS=results/dynamic.json timeout 600 python3 -m pytest -p no:cacheprovider -n 6 \
  --basetemp "$diag/t" tests/dynamic > results/dynamic.log 2>&1 || { code=1; cp results/dynamic.log "results/dynamic-failed-$(date +%s).log"; }
grep -v Deprecat results/dynamic.log | tail -n 60
echo "== 通信の後処理（検体なし、ネットワークなしのコンテナ）"
wait "$network" || code=1
tail -n 5 results/network.log
echo "== 配布物の導入、更新、巻き戻し、削除"
SABLE_INSTALL=1 SABLE_RESULTS=results/install.json timeout 500 python3 -m pytest -p no:cacheprovider \
  tests/dynamic/test_p6_install.py > results/install.log 2>&1 || code=1
tail -n 30 results/install.log
echo "== 性能（単独で実行）"
SABLE_PERF=1 SABLE_RESULTS=results/performance-case.json timeout 300 python3 -m pytest -p no:cacheprovider \
  --basetemp "$diag/p" tests/dynamic/test_p6_performance.py > results/performance.log 2>&1 || code=1
tail -n 30 results/performance.log
# T50-06はPrismのある実機、T60-03の残りはARM64の実機が要るので、P5とP6はここでは通過しない。不合格だけを失敗に数える
for phase in P5 P6; do python3 tests/gate.py "$phase" | tee "$diag/gate"; grep -q ' FAIL$' "$diag/gate" && code=1; done
for phase in P0 P2 P3 P4 P7 P8 P9 ISO EXEC UNP INJ FMT SCR API; do python3 tests/gate.py "$phase" || code=1; done
echo "SABLE_DYNAMIC_CHECK code=$code"
exit $code
