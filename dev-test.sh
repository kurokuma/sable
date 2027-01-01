#!/usr/bin/env bash
# 全試験。互いに独立した組を並列に動かし、結果を results/ に残す。
set -uo pipefail
cd "$(dirname "$0")"
mkdir -p results; rm -f results/{core,analysis,vm,network}.json
suite() { # 名前 イメージ pytest引数...
  local name=$1 image=$2; shift 2
  ./dev.sh "$image" sh -c 'SABLE_RESULTS=/tmp/r.json python -m pytest -p no:cacheprovider "$@" >&2; code=$?; cat /tmp/r.json; exit $code' sh "$@" \
    > "results/$name.json" 2> "results/$name.log"
}
pids=()
./dev.sh core sh -c 'ruff check sable tests fixtures packaging && ruff format --check -q sable tests fixtures packaging && mypy --cache-dir /tmp/m && python fixtures/gen_data.py' > results/lint.log 2>&1 & pids+=($!)
suite core core -n 6 -m "not slow" & pids+=($!)
suite analysis analysis -n 4 tests/static & pids+=($!)
suite vm selftest -n 4 tests/isolation & pids+=($!)
suite network network -n 2 tests/replay/test_p3_network.py & pids+=($!)
code=0; for p in "${pids[@]}"; do wait "$p" || code=1; done
for l in lint core analysis vm network; do echo "== $l"; tail -n 4 "results/$l.log"; done
exit $code
