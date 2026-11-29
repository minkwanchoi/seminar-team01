"""(탐색, J21) 짝 평가 다른 경로 대조.

    python static-analysis/pairwise_crosscheck.py

pairwise_eval.py는 detection_by_case.csv의 행마다 (detected, false_positives)를 바로 분류해 센다.
이 스크립트는 다른 길로 센다: 행을 먼저 '짝 원소' 두 개(결함 구역 label=1, 고친 구역 label=0)로
펼치고, (도구, 맞춤, 케이스)로 다시 묶어 짝을 만든 뒤 PrimeVul 정의(vuln-role-review 스킬
scripts/pairwise.py와 같은 판정식)로 나눈다. pairwise_eval.py의 코드는 가져다 쓰지 않는다.
결과를 results/pairwise_by_tool.csv와 칸마다 비교해 results/pairwise_crosscheck.csv에 쓰고,
하나라도 다르면 종료 코드 1.
"""
from __future__ import annotations

import csv
import sys
from collections import Counter, defaultdict
from pathlib import Path

RES = Path(__file__).resolve().parent / "results"
KINDS = ["P-C", "P-V", "P-B", "P-R"]


def classify(vuln_pred: int, safe_pred: int) -> str:
    """PrimeVul 짝 평가 정의. 짝의 취약 원소 예측과 안전 원소 예측으로 나눈다."""
    if vuln_pred == 1:
        return "P-C" if safe_pred == 0 else "P-V"
    return "P-R" if safe_pred == 1 else "P-B"


def main() -> int:
    # 1) 짝 원소로 펼치기: (tool, match, case_id, label) -> pred
    elems: dict[tuple[str, str, str], dict[int, int]] = defaultdict(dict)
    with (RES / "detection_by_case.csv").open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["analyzable"] != "1":
                continue
            key = (r["tool"], r["match"], r["case_id"])
            if key in elems:
                sys.exit(f"같은 (도구, 맞춤, 케이스)가 두 번 나옴: {key}")
            elems[key][1] = 1 if r["detected"] == "1" else 0
            elems[key][0] = 1 if int(r["false_positives"]) > 0 else 0
    # 2) 다시 묶어 나누기
    count: dict[tuple[str, str], Counter] = defaultdict(Counter)
    for (tool, match, _case), e in elems.items():
        if set(e) != {0, 1}:
            sys.exit(f"짝이 맞지 않음: {(tool, match, _case)}")
        count[(tool, match)][classify(e[1], e[0])] += 1
    # 3) pairwise_by_tool.csv와 칸마다 비교
    out, bad = [], 0
    with (RES / "pairwise_by_tool.csv").open(encoding="utf-8") as f:
        saved = list(csv.DictReader(f))
    if {(r["tool"], r["match"]) for r in saved} != set(count):
        sys.exit("묶음이 서로 다름")
    for r in saved:
        c = count[(r["tool"], r["match"])]
        for k in ["pairs", *KINDS]:
            mine = sum(c.values()) if k == "pairs" else c[k]
            same = mine == int(r[k])
            bad += not same
            out.append({"tool": r["tool"], "match": r["match"], "item": k,
                        "pairwise_eval": r[k], "crosscheck": mine, "same": int(same)})
    with (RES / "pairwise_crosscheck.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        w.writerows(out)
    print(f"짝 평가 다른 경로 대조: {len(out)}칸 중 같음 {len(out) - bad}, 다름 {bad} → results/pairwise_crosscheck.csv")
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
