"""(J22) B2 매핑 에이전트 재추출 대조.

    python analysis/mapping_recheck.py

data/recheck/agent_X.json, agent_Y.json(매핑을 보지 않은 에이전트 둘이 원문 텍스트에서 뽑은 번호)을
data/mapping_manual44.csv · data/mapping_mois49.csv와 비교해 data/recheck/mapping_recheck.csv에 쓴다.
  - 매뉴얼 44: 번호 집합, 중복여부 O 표시 번호 집합
  - 행안부 49: 항목 번호마다 CWE 집합
같은 회사 모델의 재추출이라 사람의 독립 확인이 아니다(second_check 열은 바꾸지 않음).
다른 값이 있어도 종료 코드는 0이다. 다른 값은 사람이 원문 쪽을 보고 판단한다.
결과 전에 정한 선택 수(매뉴얼 44행·O 25, 행안부 49항목·CWE 61)와 매핑 파일이 다르면 종료 코드 1.
"""
from __future__ import annotations

import csv
import json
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
    if (len(man), len(m_o), len(mois), len(w_all)) != (44, 25, 49, 61):
        print("매핑 파일이 J22의 결과 전 선택 수와 다름:", len(man), len(m_o), len(mois), len(w_all))
        return 1

    rows = []
    for name in ("X", "Y"):
        a = json.loads((OUT / f"agent_{name}.json").read_text(encoding="utf-8"))
        a_ids = {int(r["cwe"]) for r in a["manual44"] if str(r["cwe"]).isdigit()}
        a_o = {int(r["cwe"]) for r in a["manual44"] if str(r["cwe"]).isdigit() and r.get("overlap_O")}
        rows.append({"extractor": name, "list": "매뉴얼 44", "key": "번호 집합", "mapping": len(m_ids), "agent": len(a_ids),
                     "same": int(a_ids == m_ids), "only_mapping": ";".join(map(str, sorted(m_ids - a_ids))),
                     "only_agent": ";".join(map(str, sorted(a_ids - m_ids)))})
        rows.append({"extractor": name, "list": "매뉴얼 44", "key": "중복여부 O 번호 집합", "mapping": len(m_o), "agent": len(a_o),
                     "same": int(a_o == m_o), "only_mapping": ";".join(map(str, sorted(m_o - a_o))),
                     "only_agent": ";".join(map(str, sorted(a_o - m_o)))})
        a_w = {}
        for r in a["mois49"]:
            try:
                a_w[int(r["no"])] = {int(c) for c in r["cwe"] if str(c).isdigit()}
            except (TypeError, ValueError):
                continue
        for no in range(1, 50):
            got = a_w.get(no, set())
            rows.append({"extractor": name, "list": "행안부 49", "key": f"{no}번", "mapping": ";".join(map(str, sorted(w[no]))),
                         "agent": ";".join(map(str, sorted(got))) or "(없음)", "same": int(got == w[no]),
                         "only_mapping": ";".join(map(str, sorted(w[no] - got))), "only_agent": ";".join(map(str, sorted(got - w[no])))})
    with (OUT / "mapping_recheck.csv").open("w", encoding="utf-8", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        wr.writeheader()
        wr.writerows(rows)
    for name in ("X", "Y"):
        r = [x for x in rows if x["extractor"] == name]
        man_ok = all(x["same"] for x in r if x["list"] == "매뉴얼 44")
        mo = [x for x in r if x["list"] == "행안부 49"]
        bad = [x["key"] for x in mo if not x["same"]]
        print(f"재추출관 {name}: 매뉴얼 44 {'같음' if man_ok else '다름'}, 행안부 49 항목 {49 - len(bad)}/49 같음" + (f", 다른 항목 {bad}" if bad else ""))
    print("→ data/recheck/mapping_recheck.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
