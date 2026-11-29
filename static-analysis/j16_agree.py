"""J16-10: 오탐 검증 표본에서 언어별 개발자와 검토자의 판정 일치·교차표·기준선을 센다.

    python static-analysis/j16_agree.py

입력은 results/fp_holdout_team.csv(역할별 판정). 기준(결과 보기 전에 정함, docs/B_판정기록.md J16-10):
유형 일치가 12/16 이상이고 일치율이 기준선(개발자 판정에서 가장 많은 유형의 비율)보다 높으면 통과.
기준을 못 넘으면 종료 코드 1.
"""
from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
TYPES = ["위험 함수 이름 기반", "값 범위 추론 한계", "선언 모양 기반", "다른 약점이 관련 CWE로 묶임", "판단 못 함"]
DEV = {"C 개발자", "C++ 개발자"}


def main() -> int:
    rows = list(csv.DictReader(open(HERE / "results" / "fp_holdout_team.csv", encoding="utf-8")))
    dev = {int(r["no"]): r for r in rows if r["role"] in DEV}
    rev = {int(r["no"]): r for r in rows if r["role"] == "검토자"}
    n = len(dev)
    if sorted(dev) != sorted(rev) or not n:
        sys.exit("개발자·검토자 판정 표본이 서로 다름")
    bad = [r["no"] for r in rows if r["fp_type"] not in TYPES]
    if bad:
        sys.exit(f"코드북에 없는 유형: {bad}")
    same = [k for k in dev if dev[k]["fp_type"] == rev[k]["fp_type"]]
    t01 = [k for k in dev if dev[k]["t01"] == rev[k]["t01"]]
    top, tn = Counter(r["fp_type"] for r in dev.values()).most_common(1)[0]
    print(f"유형 일치: {len(same)}/{n}, 불일치: {sorted(set(dev) - set(same)) or '없음'}")
    print(f"T-01 일치: {len(t01)}/{n}, 불일치: {sorted(set(dev) - set(t01)) or '없음'}")
    print(f"기준선: 개발자 최다 유형 '{top}' {tn}/{n}")
    used = [t for t in TYPES if any(r["fp_type"] == t for r in [*dev.values(), *rev.values()])]
    print("\n교차표(행=개발자, 열=검토자)\n | " + " | ".join(used))
    for a in used:
        print(a + " | " + " | ".join(str(sum(1 for k in dev if dev[k]["fp_type"] == a and rev[k]["fp_type"] == b))
                                     for b in used))
    ok = len(same) >= 12 and len(same) / n > tn / n
    print("\nJ16-10 기준:", "통과" if ok else "못 미침")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
