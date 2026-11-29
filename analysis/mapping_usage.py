"""(탐색) CWE 버전 파일의 MITRE 매핑 권고(Mapping_Notes/Usage)를 뽑아 B2 번호에 붙인다.

MITRE는 CWE 항목마다 '취약점의 원인을 이 번호로 매핑해도 되는지'를 적는다
(Allowed, Allowed-with-Review, Discouraged, Prohibited). 제도 목록이 시험 기준으로 쓰는 번호가
이 권고와 맞는지 보는 탐색 자료다. 겹침 수치와 B6 판정은 바꾸지 않는다(docs/B_판정기록.md J19).

    python analysis/mapping_usage.py <cwec_v5.0.xml.zip> 5.0

결과: data/cwe/v<버전>/cwe_mapping_usage.csv (cwe_id, kind, abstraction, usage) 과 화면 요약.
"""
from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cwe_xml import Catalog, _local  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
LISTS = {"매뉴얼 보안약점 44": "data/mapping_manual44.csv", "행안부 49": "data/mapping_mois49.csv"}
ORDER = ["Allowed", "Allowed-with-Review", "Discouraged", "Prohibited", "(없음)"]


def usage_of(el) -> str:
    for m in el.iter():
        if _local(m.tag) == "Mapping_Notes":
            for u in m:
                if _local(u.tag) == "Usage" and (u.text or "").strip():
                    return u.text.strip()
    return "(없음)"


def list_ids(path: Path) -> list[str]:
    out: list[str] = []
    with path.open(encoding="utf-8") as f:
        for r in csv.DictReader(f):
            for x in r["cwe_ids"].replace(";", " ").split():
                if x.strip() and x.strip() not in out:
                    out.append(x.strip())
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("xml_zip", help="MITRE CWE 버전 파일(cwec_vX.Y.xml.zip)")
    ap.add_argument("version", help="버전 번호(예: 5.0). 결과 폴더 이름에 씀")
    args = ap.parse_args()

    cat = Catalog.from_zip(Path(args.xml_zip).read_bytes())
    if cat.version != args.version:
        print(f"버전이 다름: 파일 {cat.version}, 인자 {args.version}", file=sys.stderr)
        return 1
    rows = []
    for kind, table in (("Weakness", cat.weaknesses), ("Category", cat.categories), ("View", cat.views)):
        for cid, el in table.items():
            rows.append({"cwe_id": str(cid), "kind": kind,
                         "abstraction": el.get("Abstraction", ""), "usage": usage_of(el)})
    rows.sort(key=lambda r: int(r["cwe_id"]))
    out = ROOT / "data" / "cwe" / f"v{args.version}" / "cwe_mapping_usage.csv"
    with out.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["cwe_id", "kind", "abstraction", "usage"])
        w.writeheader()
        w.writerows(rows)
    print(f"{out.relative_to(ROOT)}: {len(rows)}행 (CWE {cat.version}, {cat.date})")

    by_id = {r["cwe_id"]: r for r in rows}
    print("\n(탐색) 목록별 MITRE 매핑 권고")
    for name, rel in LISTS.items():
        ids = list_ids(ROOT / rel)
        c = Counter(by_id[i]["usage"] if i in by_id else "(카탈로그에 없음)" for i in ids)
        print(f"- {name}: 번호 {len(ids)}개 · " + ", ".join(f"{k} {c[k]}" for k in ORDER + ["(카탈로그에 없음)"] if c[k]))
        for k in ("Discouraged", "Prohibited"):
            hit = [f"{i}({by_id[i]['kind']}/{by_id[i]['abstraction'] or '-'})" for i in ids
                   if i in by_id and by_id[i]["usage"] == k]
            if hit:
                print(f"    {k}: {', '.join(hit)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
