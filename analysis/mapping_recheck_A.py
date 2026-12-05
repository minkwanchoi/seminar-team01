"""(J27) B2 매핑 팀원 A 독립 재추출 대조.

    python analysis/mapping_recheck_A.py

data/recheck/second_check_A.csv(팀원 A가 매핑을 보지 않고 원문에서 옮겨 적은 번호, #11 댓글을 그대로 옮김)를
data/mapping_manual44.csv · data/mapping_mois49.csv와 비교해 data/recheck/second_check_A_compare.csv에 쓴다.
  - 매뉴얼 44: 번호 집합, 중복여부 O 표시 번호 집합 (줄 순서·항목 이름·쪽은 대조하지 않음)
  - 행안부 49: 항목 번호마다 CWE 집합
결과 전에 정한 선택 수(J27)와 다르면 종료 코드 1:
  매핑 쪽 매뉴얼 44행·O 25, 행안부 49항목·CWE 61 / A 쪽 매뉴얼 44줄·O 25줄, 행안부 49항목·번호 둘 이상 10항목.
다른 값이 있어도 종료 코드는 0이다. 다른 값은 B가 원문 쪽을 보고 정한다(A의 번호를 그대로 들이지 않음).
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
OUT = DATA / "recheck"


def ids(s: str) -> set[int]:
    return {int(x) for x in str(s).replace(";", " ").split() if x.strip().isdigit()}


def main() -> int:
    man = list(csv.DictReader((DATA / "mapping_manual44.csv").open(encoding="utf-8")))
    mois = list(csv.DictReader((DATA / "mapping_mois49.csv").open(encoding="utf-8")))
    m_ids = set().union(*(ids(r["cwe_ids"]) for r in man))
    m_o = set().union(*(ids(r["cwe_ids"]) for r in man if r["overlap_flag"].strip()))
    w = {int(r["no"]): ids(r["cwe_ids"]) for r in mois}
    w_all = set().union(*w.values())
    a = list(csv.DictReader((OUT / "second_check_A.csv").open(encoding="utf-8")))
    a_man = [r for r in a if r["list"] == "매뉴얼 44"]
    a_mo = [r for r in a if r["list"] == "행안부 49"]
    a_o_rows = [r for r in a_man if r["overlap_O"].strip() == "O"]
    a_multi = [r for r in a_mo if len(ids(r["cwe_ids"])) > 1]
    got = (len(man), len(m_o), len(mois), len(w_all), len(a_man), len(a_o_rows), len(a_mo), len(a_multi))
    if got != (44, 25, 49, 61, 44, 25, 49, 10):
        print("J27의 결과 전 선택 수와 다름(매핑 44·25·49·61, A 44·25·49·10):", got)
        return 1

    a_ids = set().union(*(ids(r["cwe_ids"]) for r in a_man))
    a_o = set().union(*(ids(r["cwe_ids"]) for r in a_o_rows))
    a_w = {int(r["row"]): ids(r["cwe_ids"]) for r in a_mo}
    rows = [
        {"list": "매뉴얼 44", "key": "번호 집합", "mapping": len(m_ids), "A": len(a_ids), "same": int(a_ids == m_ids),
         "only_mapping": ";".join(map(str, sorted(m_ids - a_ids))), "only_A": ";".join(map(str, sorted(a_ids - m_ids)))},
        {"list": "매뉴얼 44", "key": "중복여부 O 번호 집합", "mapping": len(m_o), "A": len(a_o), "same": int(a_o == m_o),
         "only_mapping": ";".join(map(str, sorted(m_o - a_o))), "only_A": ";".join(map(str, sorted(a_o - m_o)))},
    ]
    for no in range(1, 50):
        g = a_w.get(no, set())
        rows.append({"list": "행안부 49", "key": f"{no}번", "mapping": ";".join(map(str, sorted(w[no]))),
                     "A": ";".join(map(str, sorted(g))) or "(없음)", "same": int(g == w[no]),
                     "only_mapping": ";".join(map(str, sorted(w[no] - g))), "only_A": ";".join(map(str, sorted(g - w[no])))})
    with (OUT / "second_check_A_compare.csv").open("w", encoding="utf-8", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        wr.writeheader()
        wr.writerows(rows)
    man_ok = all(x["same"] for x in rows if x["list"] == "매뉴얼 44")
    bad = [x["key"] for x in rows if x["list"] == "행안부 49" and not x["same"]]
    print(f"팀원 A: 매뉴얼 44 {'같음' if man_ok else '다름'}, 행안부 49 항목 {49 - len(bad)}/49 같음" + (f", 다른 항목 {bad}" if bad else ""))
    print("-> data/recheck/second_check_A_compare.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
