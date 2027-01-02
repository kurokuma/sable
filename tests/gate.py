#!/usr/bin/env python3
"""results/*.json を検証仕様の必須ケースと突き合わせる。未実施は合格に数えない。

使い方: python tests/gate.py P0|P1|P2|P3|P4|P5|P6|P7|P8|P9|ISO|CAPE|EXEC|UNP|INJ|FMT|SCR [results]
全て合格なら終了コード0
"""

import json
import sys
from pathlib import Path

CASES = {
    "P0": {"T00-01": "L1", "T00-02": "L0", "T00-03": "L2", "T00-04": "L0", "T00-05": "L2", "T00-06": "L2",
           "T00-07": "L2", "T00-08": "L0", "T00-09": "L0", "T00-10": "L2", "T00-11": "L0", "T00-12": "L5"},
    "P1": {f"T10-0{n}": "L1" for n in range(1, 7)},
    "P2": {f"T20-0{n}": "L2" for n in range(1, 9)} | {"T20-09": "L3"},
    "P3": {"T30-01": "L1", "T30-02": "L1", "T30-03": "L1", "T30-04": "L2", "T30-05": "L3", "T30-06": "L3",
           "T30-07": "L3", "T30-08": "L3", "T30-09": "L3", "T30-10": "L3", "T30-11": "L4"},
    "P4": {"T40-01": "L2", "T40-02": "L3", "T40-03": "L1", "T40-04": "L1", "T40-05": "L1", "T40-06": "L3",
           "T40-07": "L2", "T40-08": "L0"},
    "P5": {"T50-01": "L2", "T50-02": "L2", "T50-03": "L3", "T50-04": "L3", "T50-05": "L3", "T50-06": "L5",
           "T50-07": "L0"},
    "P6": {"T60-01": "L3", "T60-02": "L2", "T60-03": "L5", "T60-04": "L5", "T60-05": "L3", "T60-06": "L0",
           "T60-07": "L5", "T60-08": "L3", "T60-09": "L0"},
    "P7": {f"T70-0{n}": "L4" for n in range(1, 9)},
    # T80-07は、利用者が用意したLLMを人が評価する任意の試験なので含めない
    "P8": {f"T80-0{n}": "L4" for n in (1, 2, 3, 4, 5, 6, 8)},
    "ISO": {"ISO-01": "L2", "ISO-02": "L2", "ISO-03": "L0", "ISO-04": "L2"},
    "CAPE": {f"CAPE-0{n}": "L1" for n in range(1, 6)} | {"CAPE-06": "L0"},
    "EXEC": {"EXEC-01": "L0", "EXEC-02": "L0", "EXEC-03": "L0", "EXEC-04": "L1", "EXEC-05": "L2", "EXEC-06": "L2"},
    "UNP": {"UNP-01": "L2", "UNP-02": "L2", "UNP-03": "L2", "UNP-04": "L1", "UNP-05": "L1", "UNP-06": "L2"},
    "INJ": {"INJ-01": "L1", "INJ-02": "L2"},
    "FMT": {"FMT-01": "L2", "FMT-02": "L2", "FMT-03": "L0", "FMT-04": "L0"},
    "SCR": {"SCR-01": "L2", "SCR-02": "L0", "RUN-01": "L2", "TLS-01": "L2", "TLS-02": "L1",
            "SCR-03": "L2", "SCR-04": "L2", "SCR-05": "L0", "SCR-06": "L2"},
    "API": {"API-01": "L0", "API-02": "L0", "API-03": "L2", "IMP-01": "L0", "IMP-02": "L0", "IMP-03": "L2",
            "SIG-01": "L0", "SIG-02": "L1", "SIG-03": "L2"},
    "P9": {"T90-01": "L3", "T90-02": "L3", "T90-03": "L5", "T90-04": "L0"},
}  # fmt: skip


def main() -> int:
    phase = sys.argv[1]
    found: dict[str, list[str]] = {}
    for path in sorted(Path(sys.argv[2] if len(sys.argv) > 2 else "results").glob("*.json")):
        for case, entry in json.loads(path.read_text("utf-8"))["cases"].items():
            # 環境により一部をskipした結果は、別の環境での全件合格で補う。失敗は必ず優先する
            found.setdefault(case, []).append(entry["status"])
    count = {"PASS": 0, "FAIL": 0, "未実施": 0}
    for case, layer in CASES[phase].items():
        seen = found.get(f"{case}/{layer}", [])
        status = "FAIL" if "FAIL" in seen else "PASS" if "PASS" in seen else "未実施"
        count[status] += 1
        print(f"{case} {layer} {status}")
    total = len(CASES[phase])
    passed = count["PASS"] == total
    print(f"{phase}: 必須{total} 合格{count['PASS']} 不合格{count['FAIL']} 未実施{count['未実施']} -> "
          + ("ゲート通過" if passed else "ゲート未通過"))  # fmt: skip
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
