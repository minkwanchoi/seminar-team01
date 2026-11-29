"""ws-cwe-guide(따로 만든 CWE 예방 가이드)의 데이터와 이 저장소 결과를 대조한다.

이 저장소의 분석 경로(fetch_cwe.py → cwe_xml.py → overlap.py)와 다른 코드로 MITRE XML에서 뽑은
가이드 데이터를 읽어, 같은 질문에 같은 답이 나오는지 본다. 결과 파일은 만들지 않고 화면에만 쓴다.

주의: 가이드도 같은 사용자와 AI 에이전트가 만들었다. 그래서 사람의 독립 확인이 아니라
'다른 계산 경로' 대조로만 본다(CLAUDE.md, docs/B_판정기록.md J18).

    python analysis/cross_check_ws_guide.py --guide ../ws-cwe-guide

대조가 어긋나면 종료 코드 1.
"""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CWE = ROOT / "data" / "cwe"
VIEWS = ("658", "659", "660")


def ids_from_csv(path: Path, col: str = "cwe_id") -> set[str]:
    with path.open(encoding="utf-8") as f:
        return {r[col].strip() for r in csv.DictReader(f) if r[col].strip()}


def manual44_ids() -> set[str]:
    out: set[str] = set()
    with (ROOT / "data" / "mapping_manual44.csv").open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            out |= {x.strip() for x in r["cwe_ids"].replace(";", " ").split() if x.strip()}
    return out


class Report:
    def __init__(self) -> None:
        self.rows: list[tuple[str, str, str, bool]] = []

    def add(self, what: str, ours, theirs) -> None:
        same = ours == theirs
        show = (lambda v: str(len(v)) + "개" if isinstance(v, set) else str(v))
        self.rows.append((what, show(ours), show(theirs), same))
        if not same and isinstance(ours, set):
            print(f"  [{what}] 이 저장소에만: {sorted(ours - theirs, key=int)[:20]}")
            print(f"  [{what}] 가이드에만: {sorted(theirs - ours, key=int)[:20]}")

    def print(self) -> bool:
        print(f"{'대조 항목':<44} {'이 저장소':>10} {'가이드':>10}  결과")
        for what, a, b, same in self.rows:
            print(f"{what:<44} {a:>10} {b:>10}  {'같음' if same else '다름'}")
        bad = sum(not s for *_, s in self.rows)
        print(f"\n{len(self.rows)}개 중 같음 {len(self.rows) - bad}, 다름 {bad}")
        return bad == 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--guide", required=True, help="ws-cwe-guide 저장소 폴더")
    args = ap.parse_args()
    guide = Path(args.guide).resolve()
    data = guide / "source" / "data"
    load = lambda name: json.loads((data / name).read_text(encoding="utf-8"))

    try:
        commit = subprocess.run(["git", "-C", str(guide), "rev-parse", "--short", "HEAD"],
                                capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit = "확인 못 함"
    print(f"가이드: {guide} (커밋 {commit})\n")

    rep = Report()
    m44 = manual44_ids()

    # 1. 매뉴얼 보안약점 점검 목록 44개
    common44 = {str(x["id"]) for x in load("common44.json")}
    rep.add("매뉴얼 44 번호 집합", m44, common44)
    txt = data / "manual_weakness_list_44.txt"
    if txt.exists():
        nums = {t.strip().removeprefix("CWE-") for t in txt.read_text(encoding="utf-8").split()
                if t.strip().removeprefix("CWE-").isdigit()}
        rep.add("매뉴얼 44 번호 집합(가이드 원문 목록 txt)", m44, nums)

    # 2. 버전별 언어별 뷰 구성원과 Weakness 수
    base = load("cwe_version_baseline.json")
    for v in base["versions"]:
        ver = v["version"]
        folder = CWE / f"v{ver}"
        if not folder.exists():
            continue
        for view in VIEWS:
            rep.add(f"CWE {ver} 뷰 {view} 구성원", ids_from_csv(folder / f"cwe_{view}.csv"), set(v["views"][view]))
        rep.add(f"CWE {ver} Weakness 수(cwe_all.csv 행 수)", len(ids_from_csv(folder / "cwe_all.csv")), v["weaknesses"])

    # 3. 가이드 대상 197개 = 매뉴얼 44 ∪ 658·659·660 (CWE 5.0)
    c197 = load("cwe_197.json")
    ours197 = m44 | set().union(*(ids_from_csv(CWE / "v5.0" / f"cwe_{v}.csv") for v in VIEWS))
    rep.add("CWE 5.0 매뉴얼 44 ∪ 언어별 뷰", ours197, {str(x["id"]) for x in c197})
    for flag, view in (("c", "658"), ("cpp", "659"), ("java", "660")):
        rep.add(f"CWE 5.0 197개 중 뷰 {view} 표시", ids_from_csv(CWE / "v5.0" / f"cwe_{view}.csv") & ours197,
                {str(x["id"]) for x in c197 if x[flag]})
    rep.add("CWE 5.0 197개 중 매뉴얼 44 표시", m44, {str(x["id"]) for x in c197 if x["common"]})

    # 4. 추상화 수준·상태(CWE 5.0)
    with (CWE / "v5.0" / "cwe_all.csv").open(encoding="utf-8") as f:
        ours_meta = {r["cwe_id"]: (r["abstraction"], r["status"]) for r in csv.DictReader(f)}
    diff = sorted((x["id"] for x in c197 if ours_meta.get(str(x["id"])) != (x["abstraction"], x["status"])), key=int)
    rep.add("CWE 5.0 197개의 추상화 수준·상태 불일치 수", 0, len(diff))
    if diff:
        print(f"  추상화·상태가 다른 번호: {diff[:20]}")

    # 5. (탐색, J19) MITRE 매핑 권고(Usage): analysis/mapping_usage.py 결과와 가이드 cwe_mapping.json
    usage_csv = CWE / "v5.0" / "cwe_mapping_usage.csv"
    if usage_csv.exists():
        with usage_csv.open(encoding="utf-8") as f:
            ours_u = {r["cwe_id"]: r["usage"] for r in csv.DictReader(f)}
        theirs_u = {str(k): (v.get("usage") or "(없음)") for k, v in load("cwe_mapping.json")["cwe"].items()}
        both = sorted(set(ours_u) & set(theirs_u), key=int)
        rep.add("CWE 5.0 매핑 권고를 비교한 번호 수(가이드 쪽 전부)", len(both), len(theirs_u))
        bad_u = [i for i in both if ours_u[i] != theirs_u[i]]
        rep.add("CWE 5.0 매핑 권고(Usage) 불일치 수", 0, len(bad_u))
        if bad_u:
            print(f"  Usage가 다른 번호: {[(i, ours_u[i], theirs_u[i]) for i in bad_u[:20]]}")

    # 6. B6(CWE 5.0) 폐기 번호 대응과 하위 관계(J20). 기준 가이드라인을 근거로 대조
    sys.path.insert(0, str(ROOT / "static-analysis"))
    from select_cases import B6_CWE_VERSION, CASE_MAP, FINDING_MAP  # noqa: E402
    bandit = load("bandit_rules.json")
    bandit = bandit if isinstance(bandit, list) else bandit.get("rules", [])
    g377 = {str(c) for r in bandit if "377" in [str(x) for x in r.get("cwe_bandit", [])] for c in r.get("cwe", [])}
    rep.add("J20 ①: 도구가 붙인 CWE-377의 대응 번호(가이드 bandit_rules.json)", {str(FINDING_MAP[377])}, g377)
    print("  J20 ②(Juliet CWE-391 → " + str(CASE_MAP[391]) + "): 가이드 197개 밖이라 가이드로는 확인 못 함")

    par = {str(x["id"]): [str(p) for p in (x.get("parents") or [])] for x in c197}
    counts = {"닿음": 0, "가이드 밖 케이스": 0, "가이드 밖 상위 거침": 0, "어긋남": 0}
    wrong = []
    with (ROOT / "static-analysis" / "juliet_cases.csv").open(encoding="utf-8") as f:
        for c in csv.DictReader(f):
            if c["match"] != "하위":
                continue
            cw = str(CASE_MAP.get(int(c["cwe_id"]), int(c["cwe_id"])))
            b2 = set(c["b2_cwe"].split(";"))
            if cw not in par:
                counts["가이드 밖 케이스"] += 1
                continue
            seen, stack, left = set(), list(par[cw]), False
            while stack:
                p = stack.pop()
                if p in seen:
                    continue
                seen.add(p)
                if p in par:
                    stack.extend(par[p])
                else:
                    left = True
            if b2 <= seen:
                counts["닿음"] += 1
            elif left:
                counts["가이드 밖 상위 거침"] += 1
            else:
                counts["어긋남"] += 1
                wrong.append((c["case_id"], c["b2_cwe"]))
    print(f"  B6 하위 케이스(CWE {B6_CWE_VERSION}): 가이드 상위 사슬로 B2 번호에 닿음 {counts['닿음']}, "
          f"확인 못 함(케이스 CWE가 가이드 197개 밖 {counts['가이드 밖 케이스']}, 가이드 밖 상위를 거침 {counts['가이드 밖 상위 거침']})")
    rep.add(f"B6 하위 케이스 중 가이드 상위 관계와 어긋나는 수(CWE {B6_CWE_VERSION})", 0, counts["어긋남"])
    if wrong:
        print(f"  어긋난 케이스: {wrong[:10]}")

    return 0 if rep.print() else 1


if __name__ == "__main__":
    sys.exit(main())
