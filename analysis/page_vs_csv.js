// 연구도구 페이지(overlap.html)가 CWE XML을 직접 불러와 계산한 값과 저장소 결과 CSV를 칸마다 대조한다.
//
// 돌리는 법
//   1. 저장소 맨 위에서 `python -m http.server 8000` 으로 띄우고, 같은 폴더에 MITRE XML(cwec_vX.Y.xml.zip)을 둔다
//      (XML은 MITRE 이용 조건 때문에 커밋하지 않음)
//   2. 브라우저로 http://localhost:8000/overlap.html 을 연 뒤, 개발자 도구 콘솔에 이 파일 내용을 붙여 넣는다
//   3. await pageVsCsv(["4.10", "4.20", "5.0"]) 를 돌린다
//
// 결과: 버전마다 표 6개(overlap_matrix·pairs·summary·reference, cwe_pillar, cwe_all)의 행 수·공통 열·칸 수·다른 칸·
// 빠진 행과, version_summary.csv의 그 버전 행과 페이지 요약(summary)의 다른 항목. 페이지가 계산하지 않는 열
// (예: cwe_all의 name)은 '저장소에만 있는 열'로 따로 적고 대조하지 않는다.
// 숫자는 소수점 6자리로 맞춘 뒤 비교한다.
window.pageVsCsv = async function (versions) {
  const norm = x => { const s = String(x ?? "").trim(); const n = Number(s); return (s !== "" && !isNaN(n)) ? String(Math.round(n * 1e6) / 1e6) : s; };
  const files = { m: "overlap_matrix.csv", p: "overlap_pairs.csv", s: "overlap_summary.csv", r: "overlap_reference.csv", pil: "cwe_pillar.csv", all: "cwe_all.csv" };
  const vsum = await load("cwe/version_summary.csv");
  const out = {};
  for (const v of versions) {
    const blob = await (await fetch(`/cwec_v${v}.xml.zip`)).blob();
    const cat = parseCatalog(await readCweFile(new File([blob], `cwec_v${v}.xml.zip`)));
    const res = await analyzeCatalog(cat);
    const one = { catVersion: cat.version, tables: {} };
    for (const [k, name] of Object.entries(files)) {
      const repo = await load(`cwe/v${v}/${name}`), page = res[k] || [];
      const rk = Object.keys(repo[0] || {}), pk = Object.keys(page[0] || {});
      const common = rk.filter(c => pk.includes(c));
      const key = r => common.slice(0, 2).map(c => norm(r[c])).join("|");
      const pm = new Map(page.map(r => [key(r), r]));
      let cells = 0, diff = 0, missing = 0; const ex = [];
      for (const r of repo) {
        const q = pm.get(key(r));
        if (!q) { missing++; if (ex.length < 3) ex.push(`없음 ${key(r)}`); continue; }
        for (const c of common) { cells++; if (norm(r[c]) !== norm(q[c])) { diff++; if (ex.length < 5) ex.push(`${key(r)}.${c}: 저장소=${r[c]} 페이지=${q[c]}`); } }
      }
      one.tables[name] = { repoRows: repo.length, pageRows: page.length, commonCols: common.length,
        repoOnlyCols: rk.filter(c => !pk.includes(c)), pageOnlyCols: pk.filter(c => !rk.includes(c)), cells, diff, missing, ex };
    }
    const row = vsum.find(x => x.version === v) || {};
    const ks = Object.keys(res.summary).filter(k => k in row);
    one.summary = { compared: ks.length, diff: ks.filter(k => norm(res.summary[k]) !== norm(row[k])).map(k => `${k}: 저장소=${row[k]} 페이지=${res.summary[k]}`) };
    out[v] = one;
  }
  return out;
};
