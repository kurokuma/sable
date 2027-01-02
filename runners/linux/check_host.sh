#!/usr/bin/env bash
# 使い方: check_host.sh [安定性試験の起動回数、既定40]
# 実機（Linux x86_64 + KVM）での準備と診断。検体、PocketNT、Windowsは使わない。書込み先はこのリポジトリと一時領域だけ。
set -uo pipefail
cd "$(dirname "$0")/../.."
root=$PWD; export SABLE_HOME=$root/.sable
step() { echo "== $1"; }
step "KVMの権限"
[ -r /dev/kvm ] && [ -w /dev/kvm ] && echo KVM_RW_OK || { echo "KVM_RW_NG: kvmグループを確認する"; exit 1; }
umask 077; mkdir -p "$SABLE_HOME/runtime" results; rm -f results/{kvm,host,dynamic}.json  # ゲストを作り直すので、以前の動的試験の結果も使わない
step "ゲストとPython依存（ハッシュ固定）"
bash packaging/setup.sh "$SABLE_HOME" packaging/requirements.lock || exit 1
venv=$SABLE_HOME/venv
export PATH=$venv/bin:$PATH PYTHONPATH=$root PYTHONDONTWRITEBYTECODE=1 SABLE_GUEST_DIR=$SABLE_HOME/guest
export SABLE_CAPA_RULES=$SABLE_HOME/rules/capa SABLE_CAPE_RULES=$SABLE_HOME/rules/cape
export SABLE_CAPE_SIGNATURES=$SABLE_HOME/rules/cape-signatures
code=0
step "隔離診断"
python3 -m sable.cli runner-selftest || code=1
step "KVMでの隔離試験（再試行なし）"
tmp=$(mktemp -d /tmp/sable.XXXX); trap 'rm -rf "$tmp"' EXIT
SABLE_RUNNER_SELFTEST=1 SABLE_TEST_ACCEL=kvm SABLE_STUB=$SABLE_HOME/stub/stub.squashfs SABLE_RESULTS=results/kvm.json \
  timeout 300 python3 -m pytest -p no:cacheprovider -n 3 --basetemp "$tmp/a" tests/isolation 2>&1 | tail -n 40
[ "${PIPESTATUS[0]}" = 0 ] || code=1
step "実機での単体試験"
SABLE_RESULTS=results/host.json timeout 300 python3 -m pytest -p no:cacheprovider -n 6 --basetemp "$tmp/b" \
  -m "not slow" --ignore tests/isolation 2>&1 | tail -n 40
[ "${PIPESTATUS[0]}" = 0 ] || code=1
step "起動の安定性（${1:-40}回、4並列）"
timeout 600 python3 - "${1:-40}" <<'P' || code=1
import collections, os, statistics, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from sable.runners import selftest
home = Path(os.environ["SABLE_HOME"])
def one(_):
    ok, _seen, r = selftest.probe(home / "guest", home / "runtime", "kvm")
    return ok, r.vm_start_ms, r.cleanup.status, r.cleanup.detail
with ThreadPoolExecutor(4) as pool:
    rows = list(pool.map(one, range(int(sys.argv[1]))))
ms = sorted(m for _, m, _, _ in rows if m is not None)
print("合格", sum(r[0] for r in rows), "/", len(rows), collections.Counter(r[2] for r in rows))
if ms:
    print("準備完了まで ms: 中央値", statistics.median(ms), "95%", ms[int(len(ms) * 0.95)], "最大", ms[-1])
for why, n in collections.Counter(r[3] for r in rows if not r[0]).most_common(5):
    print(n, why[:500])
print("残存", len(list((home / "runtime").iterdir())))
raise SystemExit(0 if all(r[0] for r in rows) else 1)
P
step "P0のゲート"; python3 tests/gate.py P0
echo "SABLE_HOST_CHECK code=$code"
exit $code
