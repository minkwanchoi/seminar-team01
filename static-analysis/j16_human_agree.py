"""J16-4·J16-5·J16-14: 팀원 A의 교차 검토(#18)와 에이전트 팀 최종 판정(J16-12)을 비교한다.

    python static-analysis/j16_human_agree.py [A 판정 CSV]
    python static-analysis/j16_human_agree.py results/fp_holdout_v2_B.csv --holdout results/fp_holdout_v2.csv --team results/fp_holdout_v2_team.csv --label B
        (J16-16 새 표본, 2026-12-03 추가)

A 판정 CSV(기본 results/fp_holdout_A.csv)는 B가 A의 빠른 입력표를 옮겨 만든다. 열:
  no, t01, fp_type, reason, by, at        A가 처음 낸 판정(합의 전)
  agreed_t01, agreed_fp_type              토론 뒤 합의한 값. 합의하지 못하면 '미합의', 토론 안 했으면 빈칸

에이전트 팀 최종: 유형은 results/fp_holdout.csv의 agent_fp_type, T-01은 results/fp_holdout_team.csv의 판정자 행.
규칙(결과 보기 전에 정함, docs/B_판정기록.md):
  J16-4  일치 건수/전체, 교차표(행=사람, 열=에이전트), 기준선(사람 판정에서 가장 많은 유형의 비율)
  J16-5  유형 일치가 12/16 이상이고 기준선보다 높으면 통과. 못 미치면 종료 코드 1
  J16-14 합의 전 값이 주 결과. 합의 후는 따로 적고 미합의는 빼지 않음(분모 유지).
         판정자별 유형 분포를 A·에이전트 팀 최종·합의 후 세 열로 적음. κ는 합의 전 값만, '탐색'
"""
from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
TYPES = ["위험 함수 이름 기반", "값 범위 추론 한계", "선언 모양 기반", "다른 약점이 관련 CWE로 묶임", "판단 못 함"]
T01 = ["결함", "오탐", "편차", "판단 못 함"]
NOT_AGREED = "미합의"


def read(p: Path) -> list[dict]:
    return list(csv.DictReader(open(p, encoding="utf-8")))


def kappa(a: dict, b: dict, keys: list[int]) -> float | None:
    n = len(keys)
    po = sum(a[k] == b[k] for k in keys) / n
    ca, cb = Counter(a[k] for k in keys), Counter(b[k] for k in keys)
    pe = sum(ca[c] * cb[c] for c in set(ca) | set(cb)) / (n * n)
    return None if pe == 1 else (po - pe) / (1 - pe)


LABEL = "A"


def crosstab(name: str, a: dict, b: dict, keys: list[int], cats: list[str]) -> None:
    used = [c for c in cats if any(a[k] == c or b[k] == c for k in keys)]
    print(f"\n{name} 교차표(행={LABEL}, 열=에이전트 팀 최종)\n | " + " | ".join(used))
    for x in used:
        print(x + " | " + " | ".join(str(sum(1 for k in keys if a[k] == x and b[k] == y)) for y in used))


def main() -> int:
    global LABEL
    ap = argparse.ArgumentParser()
    ap.add_argument("human", nargs="?", default=str(RES / "fp_holdout_A.csv"))
    ap.add_argument("--holdout", default="results/fp_holdout.csv", help="static-analysis/ 기준, agent_fp_type 열")
    ap.add_argument("--team", default="results/fp_holdout_team.csv", help="static-analysis/ 기준, 판정자 행의 t01")
    ap.add_argument("--label", default="A", help="사람 쪽 이름(출력에만 씀)")
    args = ap.parse_args()
    LABEL = args.label
    src = Path(args.human)
    if not src.exists():
        src = HERE / args.human
    if not src.exists():
        sys.exit(f"사람 판정 파일 없음: {args.human}")
    hum = {int(r["no"]): r for r in read(src)}
    agent_type = {int(r["no"]): r["agent_fp_type"] for r in read(HERE / args.holdout)}
    agent_t01 = {int(r["no"]): r["t01"] for r in read(HERE / args.team) if r["role"] == "판정자"}
    keys = sorted(agent_type)
    if sorted(hum) != keys or sorted(agent_t01) != keys or not keys:
        sys.exit(f"표본 번호가 서로 다름: {LABEL} {sorted(hum)}, 에이전트 {keys}")
    bad = [k for k in keys if hum[k]["fp_type"] not in TYPES or hum[k]["t01"] not in T01]
    if bad:
        sys.exit(f"코드북·T-01에 없는 값({LABEL}): {bad}")
    n = len(keys)
    ht = {k: hum[k]["fp_type"] for k in keys}
    h1 = {k: hum[k]["t01"] for k in keys}

    print(f"== 합의 전(주 결과, J16-4·J16-14 ①) 표본 {n}건")
    same_t = [k for k in keys if ht[k] == agent_type[k]]
    same_1 = [k for k in keys if h1[k] == agent_t01[k]]
    top, tn = Counter(ht.values()).most_common(1)[0]
    print(f"유형 일치: {len(same_t)}/{n}, 불일치: {sorted(set(keys) - set(same_t)) or '없음'}")
    print(f"T-01 일치: {len(same_1)}/{n}, 불일치: {sorted(set(keys) - set(same_1)) or '없음'}")
    print(f"기준선: {LABEL} 최다 유형 '{top}' {tn}/{n}")
    crosstab("유형", ht, agent_type, keys, TYPES)
    crosstab("T-01", h1, agent_t01, keys, T01)
    for name, a, b in (("유형", ht, agent_type), ("T-01", h1, agent_t01)):
        k = kappa(a, b, keys)
        print(f"(탐색) Cohen κ {name}: {'계산 불가(기대 일치 1)' if k is None else f'{k:.3f}'}")

    print("\n== 합의 후(따로 적음, J16-14 ②③)")
    agreed = {k: hum[k].get("agreed_fp_type", "").strip() for k in keys}
    talked = [k for k in keys if agreed[k]]
    if not talked:
        print("토론한 건 없음")
        after = dict(ht)
    else:
        after = {k: agreed[k] or ht[k] for k in keys}
        wrong = [k for k in keys if after[k] not in TYPES + [NOT_AGREED]]
        if wrong:
            sys.exit(f"합의 후 유형에 없는 값: {wrong}")
        na = [k for k in keys if after[k] == NOT_AGREED]
        same_a = [k for k in keys if after[k] == agent_type[k]]
        print(f"토론한 건: {talked}")
        print(f"합의 후 유형이 에이전트 팀 최종과 같음: {len(same_a)}/{n}, 미합의: {len(na)}/{n} {na or ''}")
        print("(합의 후 일치는 일치도로 쓰지 않음)")

    print(f"\n== 판정자별 유형 분포(J16-14 ④)\n유형 | {LABEL}(합의 전) | 에이전트 팀 최종 | 합의 후")
    for t in TYPES + [NOT_AGREED]:
        row = [sum(1 for k in keys if d[k] == t) for d in (ht, agent_type, after)]
        if any(row):
            print(f"{t} | " + " | ".join(map(str, row)))

    ok = len(same_t) >= 12 and len(same_t) / n > tn / n
    print("\nJ16-5 기준(합의 전 유형):", "통과" if ok else "못 미침")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
