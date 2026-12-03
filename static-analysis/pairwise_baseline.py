"""(탐색, J21-1) 짝 평가 독립 기준선: 두 구역의 지적이 서로 무관하다고 가정한 기대 건수.

    python static-analysis/pairwise_baseline.py

입력: results/pairwise_by_tool.csv(J21). 묶음(도구×맞춤)마다
  a = (P-C + P-V) / 짝   결함 구역을 지적한 비율
  b = (P-V + P-R) / 짝   고친 구역을 지적한 비율
  기대 P-C = 짝·a(1−b), P-V = 짝·ab, P-B = 짝·(1−a)(1−b), P-R = 짝·(1−a)b
출력: results/pairwise_baseline.csv(관측과 기대를 나란히, 기대는 소수 첫째 자리). 검정은 하지 않는다.
규칙은 결과 전에 docs/B_판정기록.md J21-1에 적었고, 손 계산(clang-tidy 정확: 90.5/5.5/240.5/14.5)과 다르면 멈춘다.
손 계산은 J24 대응표 재확인(2026-12-03)으로 clang-tidy 정확 P-C가 75→76이 되어 89.6/5.4/241.4/14.6에서 다시 계산함.
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

RES = Path(__file__).resolve().parent / "results"
KINDS = ["P-C", "P-V", "P-B", "P-R"]
HAND = {("clang-tidy", "정확"): [90.5, 5.5, 240.5, 14.5]}  # J21-1 손 계산을 J24 뒤 다시 함(96×331/351 등)


def expected(n: int, pc: int, pv: int, pr: int) -> list[float]:
    a, b = (pc + pv) / n, (pv + pr) / n
    return [n * a * (1 - b), n * a * b, n * (1 - a) * (1 - b), n * (1 - a) * b]


def main() -> int:
    rows = list(csv.DictReader(open(RES / "pairwise_by_tool.csv", encoding="utf-8")))
    out = []
    for r in rows:
        n = int(r["pairs"])
        obs = [int(r[k]) for k in KINDS]
        if sum(obs) != n:
            sys.exit(f"{r['tool']} {r['match']}: 네 결과의 합 {sum(obs)}이 짝 수 {n}과 다름")
        exp = [round(x, 1) for x in expected(n, obs[0], obs[1], obs[3])]
        hand = HAND.get((r["tool"], r["match"]))
        if hand and hand != exp:
            sys.exit(f"손 계산과 다름: {r['tool']} {r['match']} 손 {hand} 코드 {exp}")
        row = {"tool": r["tool"], "match": r["match"], "pairs": n}
        for k, o, e in zip(KINDS, obs, exp):
            row[k] = o
            row[f"{k}_expected"] = e
        out.append(row)
    with open(RES / "pairwise_baseline.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)
    for row in out:
        print(f"{row['tool']} {row['match']} 짝 {row['pairs']}: " +
              ", ".join(f"{k} {row[k]}(기대 {row[k + '_expected']})" for k in KINDS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
