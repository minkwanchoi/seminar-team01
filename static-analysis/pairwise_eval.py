"""(탐색, J21) Juliet 결함·고친 구역 짝 평가: 도구별 P-C / P-V / P-B / P-R.

    python static-analysis/pairwise_eval.py

PrimeVul(Ding et al., ICSE 2025)의 짝 평가를 Juliet에 옮겼다. 짝 하나 = 케이스 하나의
결함 구역(bad)과 고친 구역(good). 결함 쪽 예측 = detected=1, 고친 쪽 예측 = false_positives>=1.
  P-C 결함만 지적 · P-V 둘 다 지적 · P-B 둘 다 지적 없음 · P-R 고친 쪽만 지적
입력: results/detection_by_case.csv(CWE 5.0). 출력: results/pairwise_by_tool.csv.
짝 수가 J21에 결과 전에 적은 수와 다르면 종료 코드 1.
"""
from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
EXPECTED = {  # docs/B_판정기록.md J21, 결과 보기 전에 계산한 짝 수
    ("clang-tidy", "정확"): 351, ("clang-tidy", "하위"): 766,
    ("cppcheck", "정확"): 439, ("cppcheck", "하위"): 847,
    ("flawfinder", "정확"): 439, ("flawfinder", "하위"): 847,
    ("세 도구 합집합", "정확"): 439, ("세 도구 합집합", "하위"): 847,
}
KINDS = ["P-C", "P-V", "P-B", "P-R"]


def kind(bad: bool, good: bool) -> str:
    return {(True, False): "P-C", (True, True): "P-V", (False, False): "P-B", (False, True): "P-R"}[(bad, good)]


def main() -> int:
    rows = [r for r in csv.DictReader(open(RES / "detection_by_case.csv", encoding="utf-8")) if r["analyzable"] == "1"]
    count: dict[tuple[str, str], Counter] = {}
    for r in rows:
        k = (r["tool"], r["match"])
        count.setdefault(k, Counter())[kind(r["detected"] == "1", int(r["false_positives"]) >= 1)] += 1
    bad = [(k, sum(count.get(k, {}).values()), n) for k, n in EXPECTED.items() if sum(count.get(k, {}).values()) != n]
    extra = sorted(set(count) - set(EXPECTED))
    if bad or extra:
        print("짝 수가 J21의 결과 전 계산과 다름:", bad, "예상에 없는 묶음:", extra)
        return 1
    out = []
    for (tool, match), n in EXPECTED.items():
        c = count[(tool, match)]
        out.append({"tool": tool, "match": match, "pairs": n, **{k: c[k] for k in KINDS},
                    **{f"{k}_rate": f"{c[k] / n:.3f}" for k in KINDS}})
    with open(RES / "pairwise_by_tool.csv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        w.writerows(out)
    print("짝 수 대조: J21의 결과 전 계산과 모두 같음")
    for o in out:
        print(f"{o['tool']:<10} {o['match']} 짝 {o['pairs']:>4}  " + "  ".join(f"{k} {o[k]:>4}({o[k + '_rate']})" for k in KINDS))
    return 0


if __name__ == "__main__":
    sys.exit(main())
