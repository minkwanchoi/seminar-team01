# data — CWE 기준 목록과 제도별 매핑

> **연구 목적 안내:** 이 자료는 ‘신흥기술 실습’ 수업 팀 프로젝트(seminar-team01)의 연구·교육 목적 결과물입니다. 방위사업청·행정안전부 등 관계 기관의 공식 입장이나 해석이 아닙니다. 인용한 자료의 권리는 각 원저작자에게 있으며, 연구에 필요한 최소 범위로 출처를 밝혀 실었습니다.

> **분석 범위:** 공개적으로 확인할 수 있는 요구 목록만 비교합니다. 비공개 기준, 2차 자료, CWE 버전 고정, 번호 일치 방식에 따른 한계는 [docs/B_분석범위와_한계.md](../docs/B_분석범위와_한계.md)에 정리했습니다.

## 출처와 이용 조건

자료별 이용 조건, 매뉴얼 이용 근거, MITRE CWE 고지는 저장소 맨 위의 [NOTICE.md](../NOTICE.md)에 모아 두었습니다. 새 자료를 넣을 때는 NOTICE.md에 이용 조건을 먼저 적고, CWE 항목 겹침 분석 연구도구 페이지(`overlap.html`)의 "출처와 이용 조건" 절을 같은 커밋에서 맞춥니다.

### 참고문헌 (APA 7판)

행정안전부, & 한국인터넷진흥원. (2021a). *전자정부 SW 개발·운영자를 위한 소프트웨어 개발보안 가이드*. https://www.kisa.or.kr/2060204/form?postSeq=5 (출처: 행정안전부·한국인터넷진흥원의 『전자정부 SW 개발·운영자를 위한 소프트웨어 개발보안 가이드』. KISA 게시물은 공공누리 제1유형, PDF 판권면은 무단 전재·복제 금지와 이 출처 문구를 요구함)

행정안전부, & 한국인터넷진흥원. (2021b). *소프트웨어 보안약점 진단가이드*. https://www.kisa.or.kr/2060204/form?postSeq=9

최민관. (2019). CWE 분석 및 무기체계 소프트웨어 분야 적용 현황. *국방과학기술 플러스, 244*, 32–39.

방위사업청. (2024). *무기체계 소프트웨어 개발 및 관리 매뉴얼* (방위사업청 매뉴얼 제2024-6호). https://dapa.go.kr/dapa/doc/selectDocList.do?menuSeq=3042&bbsSeq=462&ctgrySeq=214

MDS인텔리전스. (2026, 2월 20일). *[CodeSonar] 무기체계 소프트웨어 개발 매뉴얼 內 보안 약점 대응 방안* [기술노트]. https://www.mdsit.co.kr/mdsit/ko/support/tech-notes/0phmk817fr5rr

minkwanchoi. (2026). *무기체계 소프트웨어 보안약점(CWE) 예방 참고 가이드* (v1.0.0) [웹 문서·데이터]. GitHub. https://github.com/minkwanchoi/ws-cwe-guide (커밋 f70e708, 2026. 11. 29. 확인. 검토를 마친 판)

The MITRE Corporation. (2023a). *Common Weakness Enumeration (CWE) list* (Version 4.10) [Data set]. https://cwe.mitre.org/data/xml/cwec_v4.10.xml.zip

The MITRE Corporation. (2023b). *Common Weakness Enumeration (CWE) list* (Version 4.11) [Data set]. https://cwe.mitre.org/data/xml/cwec_v4.11.xml.zip

The MITRE Corporation. (2025). *2025 CWE Top 25 most dangerous software weaknesses*. https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html

The MITRE Corporation. (2026a). *Common Weakness Enumeration (CWE) list* (Version 4.20) [Data set]. https://cwe.mitre.org/data/xml/cwec_v4.20.xml.zip

The MITRE Corporation. (2026b). *Common Weakness Enumeration (CWE) list* (Version 4.21) [Data set]. https://cwe.mitre.org/data/xml/cwec_v4.21.xml.zip

The MITRE Corporation. (2026c). *Common Weakness Enumeration (CWE) list* (Version 5.0) [Data set]. https://cwe.mitre.org/data/xml/cwec_v5.0.xml.zip

> 매뉴얼 44개는 처음에 MDS인텔리전스(2026)의 기술노트에서 재인용했다가, 2026. 10. 22. 현행본(제2024-6호) 원문을 확보해 직접 인용으로 바꿨습니다. 44개 번호와 중복여부 표시 25개가 기술노트와 모두 같았습니다(기술노트의 표는 그림이라, 대조 기록은 [docs/B_국방시험제도_조사.md](../docs/B_국방시험제도_조사.md) 2.1에 있음).

## 1. CWE 기준 목록 (B1, 버전별)

MITRE CWE에서 받은 기준 목록입니다. **CWE 버전마다 폴더를 따로 둡니다.** 지금은 매뉴얼 부록 7 별지2 시험확인서 예시 양식(인쇄 7-27쪽)이 적은 **4.10**("CWE-658(V4.10)", [docs/B_국방시험제도_조사.md](../docs/B_국방시험제도_조사.md)), 2026. 10. 22.에 받은 **4.20**, 그리고 2026. 10. 28.에 함께 발표된 **4.21**과 **5.0**이 있습니다(2026. 11. 28. 추가).

> **4.21·5.0에서 확인한 것(2026. 11. 28.):** 언어별 뷰 658·659·660의 크기는 4.20과 같습니다(103·97·84, 합집합 169; `data/cwe/version_summary.csv`의 `size_cwe658`·`size_cwe659`·`size_cwe660`·`view_union`). 매뉴얼 44·행안부 49의 번호에 새로 폐기된 것이 없어(`data/mapping_manual44.csv`·`data/mapping_mois49.csv`의 번호와 `cwe_all.csv`의 `status` 대조), 국내 목록 겹침 수치는 4.20과 같습니다(`version_summary.csv`의 `domestic_total`·`manual44_mois_common` 등). 보고 수치 가운데 달라진 것은 CISQ 크기 하나이고, 분류 정보도 함께 바뀌었습니다.
> - CISQ 뷰(1305)가 138개에서 137개로 줄어듭니다(`version_summary.csv`의 `cisq_size`). 빠진 것은 CWE-391입니다(`version_diff.csv`의 `removed_cwes`).
> - CWE-377·391·613이 폐기되었습니다(`data/cwe/v4.21/cwe_all.csv`·`v5.0/cwe_all.csv`의 `status`=Deprecated). 이 때문에 378·379는 Pillar까지 상위를 따라갈 수 없어 `cwe_pillar.csv`의 `pillar_name`에 그렇게 표시합니다.
> - 국내 CWE 다섯 개(493·500·582·583·608)의 Pillar가 664에서 284로 바뀌었습니다(`v4.20/cwe_pillar.csv`와 `v4.21/cwe_pillar.csv`의 `pillar_id` 비교). 국내 목록 합집합 219개 전부의 `pillar_id`를 맞춰 보면 바뀐 것은 이 다섯 개뿐입니다.
> - 5.0 XML(스키마 8)은 범주 요소의 이름이 `Category`에서 `Grouping`으로 바뀌어, `analysis/cwe_xml.py`가 두 이름을 모두 읽습니다.
> - 4.21과 5.0은 같은 날 나왔습니다(`data/cwe/versions.csv`의 `release_date`). 4.21의 CWE 목록 파일 10개(`cwe_*.csv`)는 5.0의 같은 이름 파일과 내용이 같습니다(파일마다 행 단위 비교. 5.0에만 있는 `cwe_mapping_usage.csv`는 제외).
>
> B5·B6(정적 분석 실증)은 `static-analysis/select_cases.py`의 `B6_CWE_VERSION`으로 버전을 고정합니다. 2026. 11. 29.에 4.20에서 5.0으로 바꿔 다시 판정했습니다(`docs/B_판정기록.md` J17·J20).

```
data/cwe/versions.csv          수집한 버전, 발표일, 원본 링크, 수집일, 성격별 범주 출처
data/cwe/version_summary.csv   버전마다 핵심 수치 (analysis/compare_versions.py)
data/cwe/version_diff.csv      인접 버전 사이에 목록마다 늘거나 빠진 CWE
data/cwe/version_scan.csv      MITRE 아카이브의 여러 버전(2.9~최신)에서 언어별 뷰 크기만 센 결과 (analysis/scan_versions.py)
data/cwe/v4.10/ … v5.0/         아래 표의 파일과 그 버전의 겹침 분석 결과(overlap_*.csv)
```

- **원본:** MITRE의 버전 파일(`https://cwe.mitre.org/data/xml/cwec_vX.Y.xml.zip`)에서 계산합니다. 원본 XML은 계산에만 쓰고 저장소에 넣지 않습니다.
- **검증:** 4.20을 이 방법으로 계산한 결과는 MITRE가 주는 뷰별 CSV와 아래 8개 뷰 모두 번호가 같았습니다. 이름은 XML 쪽이 더 정확합니다(예: CWE-38의 역슬래시). 다만 대조에 쓴 뷰별 CSV의 내려받은 날짜와 대조 출력은 저장소에 남기지 않았습니다.
- **언어별 뷰(658·659·660):** 조건으로 정의된 뷰라, 그 버전의 약점 중 적용 언어(`Applicable_Platforms/Language`)가 C·C++·Java인 것을 셉니다.
- **나머지 뷰:** 범주를 거쳐 약점을 담는 뷰라, 범주 구성원과 그 뷰 안의 하위 관계(ChildOf)를 따라갑니다.

| 버전 폴더의 파일 | 내용 | 4.10 | 4.20 |
|---|---|---|---|
| `cwe_658.csv` | CWE-658 Weaknesses in Software Written in C | 82 | 103 |
| `cwe_659.csv` | CWE-659 Weaknesses in Software Written in C++ | 86 | 97 |
| `cwe_660.csv` | CWE-660 Weaknesses in Software Written in Java | 77 | 84 |
| `cwe_cert_c.csv` | 해외 참고 사례: CWE-1154 Weaknesses Addressed by the SEI CERT C Coding Standard | 78 | 78 |
| `cwe_cert_cpp.csv` | 해외 참고 사례: CWE-868 Weaknesses Addressed by the SEI CERT C++ Coding Standard (2016 Version) | 95 | 95 |
| `cwe_cisq.csv` | 해외 참고 사례: CWE-1305 CISQ Quality Measures (2020) | 138 | 138 |
| `cwe_owasp2021.csv` | 참고용: CWE-1344 Weaknesses in OWASP Top Ten (2021). 비교 집합에는 넣지 않음 | 182 | 182 |
| `cwe_pillar.csv` | CWE별 최상위 범주(Pillar). 연구 관점 뷰 CWE-1000에서 기본(Primary) 부모를 따라 올라간 결과 | 933 | 944 |
| `cwe_category.csv` | CWE별 성격별 범주(CWE-1400, 22개 범주). 한글 범주명(`category_ko`)은 팀이 붙인 번역 | 944 | 944 |
| `cwe_all.csv` | 그 버전의 모든 약점과 상태(폐기 여부 확인용) | 958 | 969 |

- **CWE-1400은 4.11(2023. 4. 27.)부터 있습니다(The MITRE Corporation, 2023a, 2023b. 두 XML의 `View ID="1400"` 유무로 확인).** 그래서 4.10에는 4.20의 성격별 범주를 적용했습니다(`versions.csv`의 `category_source`).
- **Top 25는 연도별 목록이라 버전 폴더 밖에 둡니다.** `data/cwe_top25_2025.csv`(뷰 CWE-1435, 25개)를 모든 버전에서 같이 씁니다.
- **(탐색) MITRE 매핑 권고:** `v5.0/cwe_mapping_usage.csv`(`cwe_id`, `kind`, `abstraction`, `usage`)는 CWE 5.0 XML의 `Mapping_Notes/Usage` 값입니다(`analysis/mapping_usage.py`, `docs/B_판정기록.md` J19). 겹침 계산에는 쓰지 않습니다.
- **다른 계산 경로 대조:** `analysis/cross_check_ws_guide.py --guide <ws-cwe-guide 폴더>`가 따로 만든 가이드(minkwanchoi, 2026)의 데이터와 매뉴얼 44 번호, 4.10·4.20·5.0 언어별 뷰 구성원, 매핑 권고, B6(CWE 5.0)의 폐기 번호 대응과 하위 관계를 대조합니다(J18). 가이드 저장소가 있어야 돌아가므로 위 필수 검산 순서에는 넣지 않습니다.

### 열

- 공통: `cwe_id`(숫자), `cwe`(`CWE-79` 형식), `name`, `abstraction`(Pillar·Class·Base·Variant·Compound), `status`
- Top 25 추가: `rank`, `score`, `kev_cves`(CISA KEV에 오른 CVE 수), `rank_change`(2024년 대비 순위 변동, 2024 목록에 없던 항목은 `new`)
- `cwe_pillar.csv`: `cwe_id`, `name`, `abstraction`, `pillar_id`, `pillar`, `pillar_name`

## 2. 제도별 CWE 매핑 (B2)

| 파일 | 내용 | 상태 |
|---|---|---|
| `mapping_mois49.csv` | 행안부·KISA 「소프트웨어 개발보안 가이드」(2021. 11. 발행, KISA 자료실 등록 2021. 11. 29.) 구현단계 보안약점 49개 | 원문 확인(49개 항목, CWE 61개) |
| `mapping_manual44.csv` | 방사청 매뉴얼 보안약점 점검 목록 44개(현행 제2024-6호 부록 7. 제2022-6호에서 추가된 시점은 2차 자료로만 확인) | 원문 확인(제2024-6호). CWE 번호와 중복여부 표시만 인용 |

### 열

`no`(원문 순번), `category`(원문 분류), `item`(원문 항목명), `cwe_ids`(세미콜론으로 구분한 CWE 번호), `mapping_note`(매핑이 애매한 이유), `source_page`(근거 문서와 쪽), `status`(`확인` 또는 `2차 자료(원문 대조 필요)`).

두 매핑 파일 모두 끝에 판정 열 네 개가 있습니다. `status`는 원문과 대조했는지를, 아래 열은 그 번호를 어떻게 정했는지를 적습니다.

| 열 | 값 |
|---|---|
| `decision` | `채택`(원문 번호를 그대로 씀, 교차 자료와도 같음), `판단 후 채택`(자료끼리 달라 사람이 골랐음), `수정 후 채택`(원문 번호를 고쳐 씀), `보류`(합의 전이라 분석에서 뺄 후보), `미확인`(원문을 아직 못 봄) |
| `decision_reason` | 그렇게 정한 이유 |
| `checked_by` | 원문과 대조한 사람(팀 역할 A·B) |
| `second_check` | 다른 사람의 독립 확인 결과. 같은 AI에게 다시 묻는 것은 독립 확인으로 치지 않습니다. 에이전트 재추출(J22)은 이 열에 적지 않고 `data/recheck/`에 따로 둡니다 |

지금은 행안부 49 중 46개가 `채택`, 36·43·48번 3개가 `판단 후 채택`, 매뉴얼 44는 모두 `채택`입니다(CWE 버전과 무관, 두 매핑 파일의 `decision` 열, `docs/B_판정기록.md` 추적표 'B2 매핑 결정 분포' 행). 팀원 A가 매핑을 보지 않고 원문에서 번호를 다시 뽑아 보냈고(#11, 2026-12-04), B가 매핑과 비교했습니다. 행안부 49는 항목 49개 모두 같았습니다(항목 단위, CWE 61개). 매뉴얼 44는 번호 44개 중 43개가 같고 하나만 다릅니다(매핑 CWE-521, A CWE-532). `second_check`는 같은 92행이 `같음`, 그 1행이 `다름`입니다. 다른 1행은 B가 원문(부록 7 인쇄 7-11쪽) 표를 직접 다시 보고 521로 정했습니다(2026-12-05). A도 #11에서 521로 하고 A의 옮겨 적기 실수로 기록해 달라고 답했습니다(2026-12-05). 원문 19번째 줄은 '521 Weak Password Requirements'입니다(CWE 버전과 무관, `data/recheck/second_check_A_compare.csv`의 `same` 열, `analysis/mapping_recheck_A.py`, `docs/B_판정기록.md` J27과 추적표 'B2 매핑 팀원 A 독립 재추출 대조(J27)' 행). 그 전에 보강으로, 매핑을 보지 않은 에이전트 둘(서로 다른 모델)이 원문 텍스트에서 다시 뽑은 번호가 매뉴얼 44(번호 44, 중복여부 O 25)와 행안부 49(항목 49, CWE 61) 모두 매핑과 같았습니다(CWE 버전과 무관, `data/recheck/mapping_recheck.csv`의 `same` 열, `analysis/mapping_recheck.py`, `docs/B_판정기록.md` 3절 추적표 'B2 매핑 에이전트 재추출 일치(J22)' 행). 사람의 독립 확인은 아닙니다. B2는 B 쪽 작업을 마감했고(B 결정, 2026-11-30), 팀원 A의 독립 재추출은 빈 양식(`data/recheck/second_check_A_template.csv`, CWE 번호 칸이 비어 있음)으로 요청했고, A가 채운 표는 `data/recheck/second_check_A.csv`에 글자 그대로 옮겼습니다. 허용 값은 `analysis/check_inputs.py`가 검사합니다.

### 매핑 기준

1. **원문이 적은 CWE를 그대로 씁니다.** 가이드나 매뉴얼이 항목마다 참조한 CWE 번호를 옮기고, 우리가 판단해 번호를 더하거나 빼지 않습니다.
2. **1:N을 허용합니다.** 한 항목이 CWE 여러 개를 참조하면 모두 적습니다(예: 암호화되지 않은 중요정보 → 312;319). 겹침을 셀 때는 항목이 아니라 CWE 번호 단위로 셉니다.
3. **상위·하위 CWE로 넓히지 않습니다.** 원문이 Class 수준(예: CWE-119)을 적었으면 그 번호만 쓰고, 하위 Base·Variant(120·121·122·125·787 등)로 펼치지 않습니다. 이 때문에 Top 25처럼 하위 번호를 쓰는 목록과의 겹침은 실제보다 작게 나올 수 있으며, 보고서에 이 한계를 적습니다.
4. **원문에 번호가 없거나 애매하면** `mapping_note`에 이유를 적고, 팀원 A와 합의한 결과를 그 열에 남깁니다.
   - 합의 기록: 팀원 A가 #11 댓글(2026-10-24)에서 매핑 기준과 애매한 항목 처리에 동의함. #17에는 "#11, #12, #13 댓글로 합의"라고 적음
   - 번호로 짚은 것: 매뉴얼 44의 뷰에 없는 9개(코딩규칙 점검과 겹친다는 표시로 봄, 어느 규칙인지는 [추정]), 행안부 43·48번
   - 행안부 36번은 "애매한 항목 처리도 동의"에 들지만 번호로 짚지는 않음
   - 2026-12-03에 이 내용을 해당 행의 `mapping_note`에 옮김. 매핑 번호는 바뀌지 않음
5. **확인 상태를 행마다 남깁니다.** 원문 PDF와 대조한 행만 `status`를 `확인`으로 바꿉니다.

### 아직 남은 일

- `mapping_mois49.csv`는 KISA 자료실의 「소프트웨어 개발보안 가이드」(2021. 11. 발행) PDF(첨부 파일명 `소프트웨어_개발보안_가이드(2021.12.29).pdf`)에서 항목마다 "참고자료"에 적힌 CWE 번호를 옮겼습니다. 같은 자료실의 「소프트웨어 보안약점 진단가이드」(2021)와 교차 확인한 결과, 49개 중 46개가 같았습니다. 다른 3개는 다음과 같이 처리했습니다.
  - 36번(오류 메시지 정보노출): 진단가이드는 209만 적음. 개발보안 가이드의 209;497을 씀.
  - 43번(역직렬화): 진단가이드는 CWE-918(SSRF)을 적었는데, 항목 내용과 맞지 않는 오기로 보고 개발보안 가이드의 502를 씀.
  - 48번(DNS lookup): 진단가이드는 247만 적음. 개발보안 가이드의 350;247을 씀. CWE-247은 CWE 4.20 기준 폐기 상태(4.10에서도 이미 폐기)로 350으로 통합된 번호라, 분석 결과에서는 범주가 "폐기"로 표시됩니다.
  - 초안에서 바뀐 항목: 2·9·22·36·44·48·49번의 CWE, 7·29번의 항목명. 22번은 초안에 있던 311이 원문에 없어 뺐습니다. 초안은 커밋 전에 고쳐 저장소 이력에 없으므로, 22번 외 항목의 초안 값(옛 번호·항목명)은 기록이 없습니다(바뀐 항목 목록은 `docs/B_AI활용기록.md` 5절에도 있음).
- **매뉴얼 보안약점 44개는 최소 범위만 씁니다.** 현행본(제2024-6호) 부록 7 "소프트웨어 신뢰성/보안성 시험 절차"의 보안약점 점검 목록(7-10~7-11쪽)과 대조했습니다. CWE 번호와 중복여부 표시만 겹침 분석의 입력 데이터로 쓰며, 목록만 따로 배포하려는 것이 아닙니다. 이용 근거(저작권법 제24조의2, 보충적으로 제28조, 제37조 출처 명시)는 [NOTICE.md](../NOTICE.md)에 있습니다. 매뉴얼 원문 PDF는 저장소에 올리지 않습니다.
  - 열: `cwe_ids`(CWE 번호), `name`(MITRE CWE 4.20 명칭, 매뉴얼 문장이 아님), `overlap_flag`(원 표의 "중복여부" 표시 O. 원문 주석: 코딩규칙 점검·취약점 점검 항목과 중복되는 규칙. 언어별 뷰만 가리키는 것이 아님, 3절 참고), `mapping_note`(우리 분석: CWE 4.20 뷰 포함 여부), `source`(출처와 쪽), `status`(`확인`). 원 표의 순서·모양은 옮기지 않고 CWE 번호 순으로 정렬했습니다.
  - 목록은 제2022-6호(2022. 12. 2.)에서 추가되었고, 현행본 제2024-6호(2024. 12. 26.)에도 44개가 있습니다. 제2024-6호가 최신본임은 B가 확인했습니다(2026-12-03). 게시판 게시 화면은 자동 접속이 막혀 사본을 남기지 못했습니다. 추가 시점(제2022-6호)은 2차 자료(MDS인텔리전스, 2026)로만 확인했습니다.

## 3. 겹침 분석 결과 (B3)

`analysis/overlap.py`가 버전 폴더(`data/cwe/vX.Y/`)마다 만드는 파일입니다. 직접 고치지 말고 스크립트를 다시 실행합니다.

겹침(쌍별·고유·공통)은 국내 목록 다섯 개(매뉴얼 C·C++·Java 뷰, 매뉴얼 보안약점 44, 행안부 49)끼리만 계산합니다. 해외 목록(CWE Top 25, SEI CERT C·C++, CISQ 품질 측정)은 국내 시험 기준이 아니므로 참고 사례로 두고, 국내 목록이 얼마나 덮는지만 계산합니다.

| 파일 | 내용 |
|---|---|
| `overlap_matrix.csv` | CWE × 목록 0/1 매트릭스(국내 목록과 해외 참고 사례 열 모두). `n_sets`는 국내 목록 중 몇 개에 들어 있는지(해외 참고 사례에만 있으면 0). Pillar, 성격별 범주(`category`, `category_ko`) 포함. 그 버전에서 폐기되었거나 아직 없는 번호는 `pillar`가 `폐기`·`없음` |
| `overlap_pairs.csv` | 국내 목록 쌍별 크기, 교집합, 합집합, Jaccard 유사도, 한쪽에만 있는 수 |
| `overlap_summary.csv` | 국내 목록별 항목 수, 다른 국내 목록에는 없는 고유 항목 수 |
| `overlap_common.csv` | 국내 목록 모두에 공통인 CWE |
| `overlap_reference.csv` | 해외 참고 사례별 크기, 국내 목록 전체·매뉴얼·행안부 49가 덮는 수와 비율(`covered_*`, `pct_*`), 국내 목록에 없는 CWE(`missing_cwes`) |

### 버전 간 비교에서 확인한 것

| | CWE 4.10 | CWE 4.20 |
|---|---|---|
| 언어별 뷰 합집합(658∪659∪660) | 142 | 169 |
| 언어별 뷰 합집합 ∩ 행안부 49 | 15 | 16 |
| 매뉴얼 44 ∩ 행안부 49 | 33 | 33 |
| 매뉴얼 44의 "중복" 표시 25개 중 언어별 뷰에 없는 수 | 10 | 9 |

출처: `data/cwe/version_summary.csv`의 4.10·4.20 행 `view_union`·`views_mois_common`·`manual44_mois_common`·`manual44_flagged_outside_views` 열. 수치 추적: `docs/B_판정기록.md` 수치 추적표.

- 매뉴얼 보안약점 점검 목록이 "중복"으로 표시한 25개 가운데 언어별 뷰에 없는 번호는 CWE 버전에 따라 다릅니다. MITRE 아카이브의 34개 버전(2.9~5.0)을 훑어 보니 2.9~3.4.1은 11개, 4.0~4.16은 10개(CWE-209가 뷰에 들어옴), 4.17 이후(5.0까지)는 9개(CWE-190이 들어옴)였습니다(`data/cwe/version_scan.csv`). 매뉴얼이 어느 버전을 기준으로 표시했는지는 원문에 없습니다. 다만 367·369·390·400·404·489·497·628·755의 9개는 조사한 모든 버전에서 언어별 뷰에 없으므로 버전 차이로 설명되지 않고, 원문 주석("코딩규칙점검 및 취약점점검 항목과 중복되는 규칙")대로 코딩규칙 점검과 겹친다는 표시로 봅니다.
- 최민관(2019)은 취약점 점검 목록과 행안부 목록의 대조를 먼저 했습니다(원문은 CWE 3.2를 기준으로 설명함). 구버전 기준이라 개수는 이 연구와 견주지 않고, 대조의 흐름과 요지만 참고합니다(B 판단, 2026-12-01).

## 다시 만들기

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
.venv/Scripts/python analysis/fetch_cwe.py 4.20
.venv/Scripts/python analysis/fetch_cwe.py 4.10
.venv/Scripts/python analysis/check_inputs.py
.venv/Scripts/python analysis/overlap.py --all-versions
.venv/Scripts/python analysis/verify_overlap.py
.venv/Scripts/python analysis/compare_versions.py
.venv/Scripts/python analysis/scan_versions.py
.venv/Scripts/python analysis/plot_overlap.py
```

### 점검과 검산

`check_inputs.py`와 `verify_overlap.py`는 하나라도 어긋나면 멈춥니다(종료 코드 1). 멈추면 다음 단계로 넘어가지 말고 원인을 먼저 찾습니다.

- **`check_inputs.py`(분석 전):** 매핑 CSV의 모양을 봅니다. 빈 번호, 숫자가 아닌 번호, 한 행 안의 중복, 순번 중복, 허용하지 않은 `status`·`decision` 값을 찾습니다. 행 수(44·49), 고유 CWE 수(44·61), 중복여부 O 표시 수(25), 버전별로 없거나 폐기된 번호(247)도 기준값과 맞춥니다.
- **`verify_overlap.py`(분석 후):** 세 단계로 봅니다. ① [`examples/`](examples/README.md)의 손으로 센 예시가 맞는지, ② 원자료를 다른 경로(pandas 없이)로 다시 계산한 값이 저장된 `overlap_*.csv`와 같은지, ③ 보고서에 적은 수치(매뉴얼 44 ∩ 행안부 49 교집합 33(4.10·4.20·5.0 같음), 언어별 뷰 합집합 142(4.10)·169(4.20) 등)와 같은지.
- **기준값은 [`expected_counts.csv`](expected_counts.csv)에 있습니다.** 원문 대조로 정한 값이며 `basis` 열에 근거를 적었습니다. 매핑을 고쳐 기준이 바뀌면 같은 커밋에서 기준값과 근거를 함께 고칩니다. 결과에 맞추려고 기준값만 바꾸지 않습니다.

**새 CWE 버전 추가:** 버전 번호나 MITRE 버전 파일 링크를 주고, 분석·비교·그림을 다시 실행합니다. 버전을 생략하면 MITRE 사이트의 최신 버전을 받습니다.

```bash
.venv/Scripts/python analysis/fetch_cwe.py https://cwe.mitre.org/data/xml/cwec_v4.21.xml.zip
```

**브라우저에서 바로 보기:** 연구도구 페이지의 "CWE 파일 불러오기" 절에서 MITRE 아카이브(https://cwe.mitre.org/data/archive.html)의 버전 파일(`.xml.zip` 또는 `.xml`)을 고르면, 위와 같은 규칙으로 브라우저 안에서 계산해 그 버전으로 페이지를 다시 그립니다. 파일은 서버로 보내지 않으며, 결과는 저장소에 남지 않습니다(CSV로 내려받을 수 있음). 4.20과 4.10 파일로 시험해 저장소의 결과와 같음을 사람이 한 번 확인했습니다. 시험 날짜와 비교 수치는 기록하지 않았습니다([docs/B_검증보고서.md](../docs/B_검증보고서.md) 5절).

- 새 버전 결과를 만든 뒤 `version_diff.csv`에서 국내 목록 번호 중 폐기·삭제된 것이 있는지 사람이 확인합니다.
- 그림(`figures/`)은 보고서용이라 최신 버전 하나로만 만듭니다. 다른 버전은 `plot_overlap.py --cwe-version 4.10`으로 만듭니다.
- **Top 25 새 연도:** `fetch_cwe.py --top25 <Top 25 연도별 페이지 링크>`로 받고, 분석 스크립트의 Top 25 이름을 그 연도로 바꿉니다.

공개할 수 없는 자료를 팀 안에서만 함께 비교하려면 `local/mapping_*.csv`로 두고(커밋되지 않음) `analysis/overlap.py --with-local`, `analysis/plot_overlap.py --with-local` 순서로 실행합니다. 결과는 `local/out/vX.Y/`, `local/figures/`에 생깁니다.

macOS·Linux에서는 `.venv/Scripts/python` 대신 `.venv/bin/python`을 씁니다. 매뉴얼 취약점 점검이 CWE-658·659·660을 모두 쓰므로 Java(CWE-660)도 기본으로 비교에 넣습니다. C/C++만 보려면 `analysis/overlap.py --exclude-java`로 실행합니다.
