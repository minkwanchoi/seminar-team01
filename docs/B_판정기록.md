# 판정 기록과 수치 추적표 (B 작업분)

> 2026-11-21 · 팀원 B
> 분석 중에 내린 판단과 그 이유, 그리고 보고서에 쓰는 숫자가 어느 파일·명령에서 나왔는지를 적습니다.
> **기록 시점을 구분합니다.** "결과 보기 전"은 결과를 보기 전에 정한 규칙이고, "결과 본 뒤"는 결과를 보고 나서 정했거나 이번에 처음 적은 것입니다. 결과 본 뒤 정한 분석은 보고서에서 '탐색'으로 표시합니다.

## 1. B2~B4: 결과 본 뒤 정리한 판단 (사후 기록)

B2~B4는 2026-10-22에 결과가 나왔고, 아래 판단은 이 문서를 만들며 처음 한곳에 모았습니다. 그래서 모두 사후 기록입니다.

| 번호 | 판단 | 이유 | 정한 때 | 보고서 표시 |
|---|---|---|---|---|
| J1 | 원문이 적은 CWE 번호를 그대로 쓰고 더하거나 빼지 않음 | 매핑에 연구자 판단이 섞이지 않게 | 첫 매핑·분석 커밋(5bedfdc)의 `data/README.md` 매핑 기준. 결과보다 먼저였는지는 기록이 없음 | 본 분석 |
| J2 | 상위·하위 CWE로 펼치지 않음 | 원문이 적은 수준을 그대로 비교. 펼치면 펼치는 규칙이 또 하나의 판단이 됨 | 같음 | 본 분석. 펼친 결과는 '탐색' |
| J3 | 36·43·48번은 개발보안 가이드(2021a)를 따름 | `data/mapping_mois49.csv`의 `decision_reason` | 교차 대조 때 | 본 분석 |
| J4 | 겹침은 국내 목록 다섯 개끼리만 세고, 해외 목록은 국내가 덮는 비율만 봄 | 해외 목록은 국내 시험 기준이 아님 | 결과 본 뒤(2026-10-22) | 본 분석. 바꾼 이유를 보고서에 적음 |
| J5 | Java 뷰(CWE-660)도 기본으로 넣음 | 매뉴얼 취약점 점검이 세 뷰를 모두 씀 | 결과 본 뒤 | 본 분석. `--exclude-java` 결과는 '탐색' |
| J6 | "중복" 표시 25개 중 언어별 뷰 밖 9개를 코딩규칙과의 겹침으로 해석 | 32개 버전 모두에서 뷰 밖. 원문 주석과 맞음. 4.21·5.0을 더한 34개 버전에서도 같음(`data/cwe/version_scan.csv`, 2026-11-29) | 결과 본 뒤 | '탐색'(해석) |

## 2. B6: 판정 규칙

### 2.1 경과 (2026-11-21)

이 절의 초안(R1~R6)과 B6 본 실행·판정은 같은 날 따로 진행되어, 본 실행(`run_tools.py --all --name all-20261121`)과 판정 코드(`static-analysis/judge.py`)를 만들 때 초안을 보지 못했습니다. 그래서 실제 판정은 아래 2.2의 규칙(J7~J15)으로 했습니다.

- **결과 보기 전에 코드로 정함:** J7~J12, J14, J15. 본 실행이 도는 동안 시험 실행 케이스 3개(CWE-416·476·78)의 출력만 보고 정했습니다. 판정 코드를 1,285개 케이스 전체 결과에 처음 돌리기 전에 모두 정했고, 전체 결과를 본 뒤 바꾼 규칙은 없습니다.
- **다만 이 문서에 미리 적지는 않았습니다.** 그래서 기록 자체는 사후 기록입니다.
- **결과 본 뒤 정함:** J13(대표 수치를 '같은 번호' 기준으로 함, 아래 변경 이력)과 오탐 표본의 유형 분류. 유형 분류는 결과를 읽어야 할 수 있는 일이라 처음부터 사후 판단입니다. 연습 표본 15건의 유형은 AI 에이전트(Claude Opus 5.5)가 나눴고 사람은 아직 검토하지 않았습니다(2026-11-26 정정: 이전 문서에는 '한 사람이 나눔'으로 잘못 적혀 있었음).

### 2.2 실제로 쓴 규칙

| 번호 | 규칙 | 초안과 비교 | 정한 때 |
|---|---|---|---|
| J7 | **구역:** `#ifndef OMITBAD … #endif` 안을 결함 구역, `#ifndef OMITGOOD … #endif` 안을 정상 구역으로 봄. `main`(INCLUDEMAIN) 등 나머지는 판정에 쓰지 않음 | R1·R3은 'bad/good 함수 안'. Juliet은 bad 쪽 보조 함수(badSink 등)도 OMITBAD 안에 두므로, 함수 이름 대신 구역으로 나눔. R1의 '결함 줄과 같은 함수'보다 넓음 | 결과 보기 전 |
| J8 | **탐지:** 결함 구역 안에 관련 CWE(J9) 지적이 하나라도 있으면 탐지. 매니페스트 결함 줄과 같은 줄은 '정확한 줄'로 따로 셈 | R1보다 넓음(같은 구역이면 결함 줄과 다른 함수여도 탐지). 결함 줄 기준은 `exact_line` 열로 함께 남김 | 결과 보기 전 |
| J9 | **관련 CWE:** 지적 CWE가 케이스 CWE, 매니페스트의 결함 CWE, 케이스를 맞춘 B2 번호 가운데 하나와 같거나, CWE-1000의 ChildOf 상위·하위(Pillar 제외)이면 관련으로 봄. J17의 버전 기준(2026-11-21~28은 4.20, 2026-11-29부터 5.0) | R2와 같은 방향. 다만 B2 번호의 상위·하위도 넣음(예: CWE-121 케이스에서 flawfinder의 CWE-120). 형제 CWE를 B2 번호로 묶는 판단이 더해짐 | 결과 보기 전(시험 실행 3개 뒤) |
| J10 | **CWE 붙이기:** cppcheck·flawfinder는 도구가 붙인 CWE를 씀. clang-tidy만 대응표 `static-analysis/clang_tidy_cwe.csv`(검사 49개, 메시지 조건 포함)를 씀 | R2는 cppcheck도 대응표를 쓰자고 했으나, cppcheck 2.13.0은 XML에 `cwe`를 붙임 | 대응표 초안은 본 실행 도중 나온 출력의 검사 이름으로, 검사 4개와 `alloca` 메시지 조건은 본 실행이 끝난 뒤 판정 전에 더함 |
| J11 | **오탐:** 정상 구역의 관련 CWE 지적. 관련 없는 지적은 세지 않음 | R3과 같음(관련 CWE 조건이 더해짐) | 결과 보기 전 |
| J12 | **분석 불가:** clang-tidy가 컴파일 오류를 낸 파일은 그 도구의 분모에서 뺌(169개: Windows 전용 145, `wchar_t` 문자열을 윈도가 아닐 때의 `fopen`·`open`·`getenv`에 넘기는 CWE-23·36 C++ 24) | R4와 같음 | 결과 보기 전 |
| J13 | **집계:** 정확·하위를 나누어 세고, 대표 수치는 '같은 번호'(정확 케이스만) 기준으로 씀. 정확·하위를 합친 '충족(느슨)'은 '탐색'으로 표시. 오탐 지적 수(889건 등)는 J11 정의대로 정확·하위 케이스를 함께 센 집계라 이 '탐색' 대상이 아님(B 결정, 2026-11-30. 결과 문서 2절 문구도 이에 맞춤) | R5와 같음 | **결과 본 뒤** 바꿈(변경 이력) |
| J14 | **충족 문턱:** 같은 번호 케이스를 한 건이라도 탐지(주), 절반 이상 탐지(엄격). 제도 항목은 문서 항목 단위로 세고, 항목에 CWE가 여럿이면 하나라도 충족하면 충족 | 초안에 없음 | 결과 보기 전(문턱값). 항목 단위로 센 것은 시험 실행 3개 판정 뒤 |
| J15 | **도구 버전:** cppcheck 2.13.0, clang-tidy(LLVM) 18.1.3, flawfinder 2.0.19 | R6과 같음 | 결과 보기 전 |
| J17 | **CWE 버전 고정:** B5·B6(케이스 선택의 하위 관계, 판정의 관련 CWE)은 `B6_CWE_VERSION` 한 버전으로 고정. 2026-11-28에 4.20으로 고정했고, 2026-11-29에 5.0으로 바꿔 다시 판정함(J20). 다른 버전으로 본 결과는 '탐색' | 초안에 없음 | 결과 본 뒤(2026-11-28). 4.21·5.0이 2026-10-28에 나와, 기본값이 '최신'이면 다시 돌릴 때 결과가 말없이 바뀌므로 고정함. 본 실행 결과는 바뀌지 않음 |
| J18 | **외부 자료 대조:** ws-cwe-guide(커밋 `f70e708`)의 데이터와 매뉴얼 44 번호, CWE 4.10·4.20·5.0 언어별 뷰 구성원, Weakness 수, 5.0의 '매뉴얼 44 ∪ 언어별 뷰'를 `analysis/cross_check_ws_guide.py`로 대조함. 같은 사용자와 AI가 만든 자료이므로 '다른 계산 경로'로만 보고 사람의 독립 확인으로 세지 않음. 가이드는 검토를 마친 자료임(B 확인, 2026-11-29). 2026-11-29 B6(CWE 5.0)의 폐기 번호 대응과 하위 관계도 대조 항목에 더함 | 초안에 없음 | 결과 보기 전(2026-11-29). 대조 항목을 정하고 스크립트를 쓴 뒤 처음 돌림. 다만 매뉴얼 44 번호가 같다는 것은 2026-11-27 가이드 검토 때 이미 봤음 |
| J19 | **(탐색) MITRE 매핑 권고:** CWE 5.0 XML의 `Mapping_Notes/Usage` 값을 B2 번호(매뉴얼 44, 행안부 49)마다 붙여 목록별로 셈. `Discouraged`·`Prohibited` 번호는 "MITRE가 취약점 원인 매핑에 쓰지 말라고 한 번호"로만 적음. 겹침 수치와 B6 판정은 바꾸지 않음. 이 저장소 코드(`analysis/mapping_usage.py`)로 뽑고 가이드의 `cwe_mapping.json`과 대조함 | 초안에 없음 | 결과 보기 전(2026-11-29) 이 규칙을 먼저 적음. 분석 방법을 새로 고른 것이라 결과는 '탐색' |
| J20 | **B5·B6을 CWE 5.0으로 다시 돌릴 때 폐기 CWE 처리:** B의 기준 가이드라인 ws-cwe-guide(커밋 `f70e708`)를 따름. ① 도구가 붙인 CWE-377은 어느 도구든(clang-tidy 대응표의 `insecureAPI.mktemp`, flawfinder의 tmpfile·mktemp 지적 2건: `static-analysis/_runs/all-20261121/flawfinder/`의 CWE-459 케이스 2개 출력 CSV에서 `CWEs`=CWE-377인 행(char_01 34행 mkstemp, wchar_t_01 26행 mktemp), 커밋하지 않는 파일) 가이드의 `source/data/bandit_rules.json`과 같이 CWE-59로 대응. ② 가이드에 처리가 없는 CWE-391 케이스 3개(sqrt·strtol·wcstombs, errno 미확인)는 CWE-252로 대응. MITRE 5.0 폐기 설명이 '확인 자체가 없음'의 짝으로 252를 들고, 252가 754의 하위라 4.20과 같은 '하위' 분류가 유지됨. 754로 대응하면 '정확' 케이스가 새로 생겨 버전 변경과 분류 변경이 섞이므로 택하지 않음. ③ 5.0 선택 차이(결과 보기 전 계산): 391 케이스 3개가 관계를 잃고, CWE-500 케이스 1개가 285·732 아래로 새로 들어옴. ④ ②를 정할 때 4.20 판정 결과(391 케이스 3개는 세 도구 모두 미탐지)는 이미 공개돼 있었음. 252를 고른 이유는 분류 유지이며 탐지 결과가 아님(754였어도 미탐지라 충족 수는 같고, 같은 번호로 시험 가능 수만 달라짐). ⑤ 기준 가이드라인 대조(2026-11-29, `analysis/cross_check_ws_guide.py`): ①은 가이드 `bandit_rules.json`(B108·B306, 377 → 59)과 같음. ②는 252·391이 가이드 197개 밖이라 가이드로는 확인 못 함. 새로 들어온 CWE-500의 상위 사슬(500 → 493 → 732 → 285)은 가이드 `cwe_197.json`의 `parents`와 같음 | 초안에 없음 | 결과 보기 전(2026-11-29). ①의 범위를 clang-tidy에서 모든 도구로 넓히고 ②를 B가 정함(같은 날, 판정 결과를 보기 전). 재실행 전까지 J17(4.20 고정)이 유효함 |
| J21 | **(탐색) 짝 평가(PrimeVul, 결과 보기 전 · 2026-11-29):** Juliet 케이스 하나의 결함 구역(bad)과 고친 구역(good)을 한 짝으로 봄. 입력은 `static-analysis/results/detection_by_case.csv`(CWE 5.0, `judge.py --run all-20261129`)의 `analyzable`=1 행. 결함 쪽 예측 = `detected`=1, 고친 쪽 예측 = `false_positives`≥1. P-C(결함만 지적), P-V(둘 다 지적), P-B(둘 다 지적 없음), P-R(고친 쪽만 지적)을 도구별·세 도구 합집합별, `match`(정확·하위)별로 셈. 대표는 정확(J13과 같음). 결과 전 선택 수: 짝 수 = clang-tidy 351·766, cppcheck 439·847, flawfinder 439·847, 합집합 439·847(정확·하위). 코드가 낸 짝 수가 다르면 멈춤. VD-S는 정적분석 도구에 점수가 없어 쓰지 않음. 탐지·오탐 합계(3절)는 이미 공개돼 있었고, 짝 단위 결합 분포는 아직 보지 않음. 새 분석이라 전체를 '탐색'으로 표시하고 도구 성능 평가로 읽지 않음(정적분석 결과 0절) | 초안에 없음 | 결과 보기 전(2026-11-29). 커밋 전에 적음. 결과 절(정적분석_결과 5.4)은 GD 게이트에서 두 번 보류된 뒤 고쳐 B가 통과로 정함(2026-11-30) |
| J21-1 | **(탐색) 짝 평가 독립 기준선(2026-12-01 추가, 기준선 계산 전):** 묶음(도구×맞춤)마다 결함 구역을 지적한 비율 a=(P-C+P-V)/짝, 고친 구역을 지적한 비율 b=(P-V+P-R)/짝을 그대로 두고, 두 구역의 지적이 서로 무관하다고 가정한 기대 건수 P-C=짝·a(1−b), P-V=짝·ab, P-B=짝·(1−a)(1−b), P-R=짝·(1−a)b를 관측 건수와 나란히 적음(8묶음). 관측 P-C가 기대보다 크면 '결함 구역을 가려 지적하는 쪽'으로만 읽고 검정은 하지 않음. PrimeVul 표 VIII의 무작위 기준선은 계산식이 없어 이 값과 같은 것이 아님. 코드 대조용 손 계산(clang-tidy 정확, 짝 351): a=95/351, b=20/351 → 기대 P-C 89.6, P-V 5.4, P-B 241.4, P-R 14.6. 계산 `static-analysis/pairwise_baseline.py` → `results/pairwise_baseline.csv`. 이 행은 계산 전에 적었으나 커밋은 계산 뒤에 함(같은 커밋이라 순서는 커밋으로 확인 못 함) |
| J22 | **B2 매핑 에이전트 재추출(보강, 결과 보기 전 · 2026-11-30):** 팀원 A의 독립 재추출(`second_check`)이 아직이라, 매핑을 보지 않은 새 대화의 에이전트 둘(서로 다른 모델)이 원문 텍스트만 읽고 번호를 다시 뽑음. 원문: 매뉴얼 제2024-6호 부록 7의 보안약점 점검 목록(CWE 번호·중복여부 O), 행안부·KISA 개발보안 가이드(2021a) 구현단계 49개 항목의 '참고자료' CWE. 둘 다 kordoc으로 옮긴 텍스트(`local/sources/`, 커밋하지 않음). 대조: 매뉴얼은 번호 집합과 O 표시 번호 집합, 행안부는 항목 번호마다 CWE 집합이 `data/mapping_manual44.csv`·`data/mapping_mois49.csv`와 같은지. 결과 전 선택 수: 매뉴얼 44행(O 25), 행안부 49항목(CWE 61)(CWE 버전과 무관, `data/mapping_manual44.csv`의 행 수·`overlap_flag`, `data/mapping_mois49.csv`의 행 수·`cwe_ids`). 다른 값이 나오면 원문 쪽을 사람이 봄(에이전트가 고치지 않음). 같은 회사 모델의 재추출이라 사람의 독립 확인이 아니며 `second_check` 열은 바꾸지 않음. 진단가이드(2021b)와의 교차 확인(36·43·48번)은 대상 아님 | 초안에 없음 | 결과 보기 전(2026-11-30). 커밋 전에 적음. 결과: 재추출관 X(claude-opus-5-5)·Y(claude-sonnet-5-5) 모두 매뉴얼 44 번호 44/44·O 25/25, 행안부 49 항목 49/49가 매핑과 같음(CWE 버전과 무관, `data/recheck/mapping_recheck.csv`의 `same` 열, 추적표 'B2 매핑 에이전트 재추출 일치(J22)' 행). 두 응답 JSON은 주 세션이 파일로 옮겨 적었고 보고 요약과 다시 대조함. 같은 kordoc 텍스트를 읽어 PDF 변환 오류는 함께 놓칠 수 있음 |
| J23 | **남은 B 문서 9개의 출처 검증 범위(판정 전 · 2026-12-03):** 대상은 정적분석_결과, B_에이전트팀_설계, B_판정기록, B_검증보고서, B_AI활용기록, 재현_절차, static-analysis/README, B_위임규칙, B_시연대본. fact-verify가 쪼갠 주장 중 문장에 외부 출처(논문, 제도 문서, MITRE, NIST SARD, 도구 버전·라이선스, ws-cwe-guide, 링크, 강의자료)를 가리키는 낱말이 있는 것만 판정함(낱말 목록은 `local/fv/scope_ext.py`). 나머지는 저장소 계산 결과라 OUT_OF_SCOPE로 두고 사유를 적음. 판정자는 원고에서 원장에 없는 외부 출처 문장을 새 주장으로 더함. Juliet .zip 링크는 접속(probe)하지 않고 확인 못 함으로 둠. 판정은 이전 판정이 없는 사본을 받은 새 대화의 판정자가 함 | 판정 전 계산: 주장 664건 중 116건이 범위 안(문서별 13·9·29·20·31·2·4·7·1). 저장소 수치는 스크립트 검산과 추적표가 맡음 | 2026-12-03, B 결정 |

- 시험 실행 케이스 3개는 본 결과(4.20 1,285개, 5.0 1,286개)에도 들어 있습니다. 규칙을 정할 때 이 3개의 출력을 봤습니다.
- 초안 R1~R6 확정: 위 J7~J15로 대신합니다(2026-11-21, B 확인).

### 2.3 오탐 유형 검증 계획 (J16, 결과 보기 전 · 2026-11-26)

11주차 강의의 검증 절차(연습으로 코드북 확정 → 검증 표본 → 사람 판정 먼저 저장 → 교차표, 기준선과 함께 읽기)를 오탐 유형 분류에 적용합니다. 아래는 검증 표본의 판정을 보기 전에 정한 것입니다.

| 번호 | 규칙 |
|---|---|
| J16-1 | **코드북 v1 고정:** `static-analysis/fp_codebook.md` v1(유형 4개와 '판단 못 함'). 연습 표본 15건(`results/fp_sample.csv`, `set`=연습)으로 만들었으며 검증에는 쓰지 않음 |
| J16-2 | **검증 표본:** 오탐 후보 889건에서 연습 표본을 빼고 씨앗 20261126으로 도구별 8건씩 뽑음(`sample_fp.py --set 검증 --exclude results/fp_sample.csv --per-tool 8 --seed 20261126` → `results/fp_holdout.csv`). cppcheck은 오탐 5건이 모두 연습 표본에 들어가 검증 표본에 없음 |
| J16-3 | **순서:** 사람(B)이 코드북 v1로 `human_*` 열을 먼저 채워 커밋함 → 그 뒤 에이전트가 사람 열을 보지 않고 `agent_*` 열을 채움(모델·시각 기록) |
| J16-4 | **잴 것:** 일치 건수/전체, 교차표(행=사람, 열=에이전트), 기준선(사람 판정에서 가장 많은 유형의 비율)을 함께 적음 |
| J16-5 | **판정 기준:** 일치가 12/16 이상이고 기준선보다 높으면 '검증 표본에서 코드북 v1로 사람과 에이전트가 맞음'으로만 적음. 못 미치면 에이전트 분류를 결과 문서에서 '검증 안 됨'으로 표시하고, 불일치 사례로 코드북 v2를 만들어 새 표본으로 다시 검증함 |
| J16-6 | **주장 범위:** 검증 표본 16건의 범위만 주장함. 889건 전체의 유형 비율은 말하지 않음. 사람 한 명의 판정은 '사람 1인 기준'으로 적고, 팀원 A의 독립 판정(#18)은 따로 셈 |
| J16-8 | **에이전트 팀 판정(2026-11-29 추가, 결과 보기 전):** B의 결정으로 검증 표본 16건을 ws-cwe-guide T-01(경고마다 결함·오탐·편차로 판정하고 코드 위치·판정 사유·판정자를 남김, 부록 G 6-4)에 따라 에이전트 팀이 판정함. 사람 판정(J16-3)은 이번에 하지 않음 |
| J16-9 | **역할:** ① 언어별 개발자 에이전트(C 13건, C++ 3건)가 코드북 v1로 판정 ② 검토자 에이전트가 개발자 결과를 보지 않고 16건을 따로 판정(개발자와 다른 모델) ③ 판정자 에이전트가 둘을 보고 최종 유형을 정하고 근거를 남김. 셋 다 새 대화이고, `fp_sample.csv`(연습 표본의 AI 초안)와 사람 열은 보지 않음 |
| J16-10 | **잴 것과 기준:** 개발자와 검토자의 일치 건수/16, 교차표(행=개발자, 열=검토자), 기준선(개발자 판정에서 가장 많은 유형의 비율). 12/16 이상이고 기준선보다 높으면 '검증 표본에서 코드북 v1로 에이전트 사이 판정이 맞음'으로만 적음. 못 미치면 '검증 안 됨'으로 표시하고 불일치 사례로 코드북 v2를 만듦 |
| J16-11 | **주장 범위와 기록:** 같은 회사 모델끼리의 판정이라 사람의 독립 확인이 아님. 결과는 '에이전트 팀 판정, 사람 확인 아님'으로 적음. 역할별 판정은 `results/fp_holdout_team.csv`, 판정자의 최종 판정은 `fp_holdout.csv`의 `agent_*` 열에 적고 `human_*` 열은 비워 둠. 사람 판정이 나중에 생기면 J16-4의 사람-에이전트 비교를 따로 함 |
| J16-12 | **결과(2026-11-29, 결과 본 뒤 기록):** 개발자·검토자 유형 일치 16/16, 기준선 13/16(위험 함수 이름 기반)이라 J16-10 기준 통과. T-01 일치 15/16(8번만 갈림, 판정자가 오탐으로 정함). 최종: 오탐 14(위험 함수 이름 기반 13, 값 범위 추론 한계 1), 결함 2(5·7번, 다른 약점이 관련 CWE로 묶임). T-01 일치와 κ·α는 J16-10에 정하지 않은 비교라 탐색. (탐색) 유형 κ 1.000·α 1.000, T-01 κ 0.771·α 0.777. 결과 절(정적분석_결과 5.3)은 GD 게이트에서 두 번 보류된 뒤 고쳐 B가 통과로 정함(2026-11-30) |
| J16-13 | **가이드 예시 기준 재판정(2026-11-30 추가, 결과 보기 전):** B의 제안으로 검증 표본 16건을 기준 가이드라인 ws-cwe-guide의 규칙별 해설(`docs/cwe/<번호>.md`)에 있는 언어별 '나쁜 예·좋은 예'를 기준으로 다시 판정함. 역할 에이전트 넷(`fp-dev-c`·`fp-dev-cpp`·`fp-reviewer`·`fp-judge`, 도구는 읽기만)이 J16-9와 같은 순서로 판정하되, 케이스 CWE와 도구가 붙인 CWE의 해설에서 고친 코드가 '좋은 예'의 형태를 따르는지, 도구가 짚은 줄이 '나쁜 예'의 형태와 같은지를 근거로 적음. 가이드 197개 밖 CWE(예: 252)는 '가이드 범위 밖, 확인 못 함'으로 적음. 잴 것: 판정자 최종(유형·T-01)이 J16-12와 같은 건수/16과 다른 번호. 다른 건은 B가 정함. 같은 회사 모델의 판정이라 사람 확인이 아님. 결과는 `results/fp_holdout_guide.csv`에 따로 두고 `agent_*` 열은 바꾸지 않음. 첫 시도(2026-11-30)는 무효: 표본 파일에 이미 채워진 `agent_*` 열을 C 개발자가 보았다고 밝힘(파일 읽기 도구는 열을 골라 읽지 못함). 이전 판정 열을 뺀 사본(`local/j16/holdout_blind.csv`)으로 세 역할을 새 대화에서 다시 돌림. 결과(2026-11-30, CWE 5.0, B2 목록 케이스의 관련 CWE 오탐에서 뽑은 표본): 판정자 최종은 J16-12와 유형 15/16·T-01 16/16 같음(`results/fp_holdout_guide.csv`의 `same_as_j16_12`·`same_t01_as_j16_12`). (탐색) 개발자·검토자 일치는 유형 15/16·T-01 16/16(`dev_fp_type`·`reviewer_fp_type`·`dev_t01`·`reviewer_t01`, J16-13에 미리 정한 비교가 아님). 다른 2번은 J16-12 '값 범위 추론 한계' 대 J16-13 '위험 함수 이름 기반'이었고 B가 '값 범위 추론 한계'로 정함(J16-12 유지, `agent_*` 열 변경 없음). 가이드가 직접 쓴 나쁜 예·좋은 예는 119·134·676·78에만 있고, 120·121·122·124·126·127·401·690은 MITRE 원문 예시만. 5번이 짚은 CWE-252는 해설이 없어 가이드 범위 밖, 확인 못 함(I-06·CERT ERR33-C로 판단). 실행 기록(2026-12-01 보충, 대화 기록의 호출 시각): 개발자 둘·검토자는 2026-11-30 22:55(KST) 이전 판정 열을 뺀 사본으로 한 번씩, 판정자는 22:59에 한 번 판정함. 모델은 역할 정의 기준으로 개발자·판정자 claude-opus-5-5(세션 모델 상속), 검토자 claude-sonnet-5-5. 22:51의 첫 시도는 무효 |
| J16-14 | **팀원 A 교차 검토(#18) 보고 방식(2026-12-01 추가, A 결과 보기 전):** ① 합의 전 값을 주 결과로 함. A의 판정(`human_*`)과 에이전트 팀 최종(`agent_*`, J16-12)을 J16-4대로 비교하고, 유형과 T-01을 각각 일치 건수/16·교차표·기준선으로 적음 ② 불일치 건을 A와 B가 토론해 합의하면 합의 후 값을 따로 적음. 합의 전 값은 덮어쓰지 않음 ③ 끝까지 합의하지 못한 건은 빼지 않고 '미합의'로 남겨 분모 16을 유지함. Kwon et al.(2023) 4.3·7절은 미합의 5건을 뺐으나, 16건에서 빼면 어려운 건만 빠지는 편향이 생김 ④ 판정자별 유형 분포를 A·에이전트 팀 최종·합의 후 세 열로 나란히 적음(ReDef 5절 표 3 방식) ⑤ κ·α는 합의 전 값으로만 계산하고 '탐색'으로 표시함. 합의 후 일치는 일치도로 쓰지 않음 ⑥ 통과 기준은 J16-5, 주장 범위는 J16-6·J16-11을 따름. 계산은 `static-analysis/j16_human_agree.py`(A 판정 전에 작성. 가짜 입력으로 손 계산과 같음을 확인함: 유형 13/16, T-01 15/16, 합의 후 14/16·미합의 1, 기준선 11/16, κ 0.560) |
| J16-7 | **연습 표본:** 15건도 사람이 코드북 v1로 다시 판정해 `human_fp_type`에 적음. 다만 코드북을 만든 표본이라 일치율은 검증 근거로 쓰지 않음 |

### 변경 이력

| 날짜 | 바꾼 규칙 | 이유 | 영향받는 결과 |
|---|---|---|---|
| 2026-12-03 | J16-3: B의 사람 판정(`human_*` 열)을 하지 않음. 사람 확인은 팀원 A의 독립 교차 판정(#18)으로 둠 | B 결정(2026-12-03). 검증 표본은 이미 에이전트 팀이 판정함(J16-8) | 없음. `human_*` 열은 비어 있음. A의 판정이 오면 J16-4·J16-14대로 비교함 |
| 2026-12-01 | J16-14: 팀원 A 교차 검토(#18)의 보고 방식(합의 전 값이 주 결과, 미합의는 빼지 않음, 판정자별 분포를 나란히, κ·α는 합의 전 값만) | 논문 세 편 정독(Kwon et al. 4.3·7절, ReDef 5절 표 3)에서 가져옴. A의 판정이 오기 전에 적음 | 아직 없음. A의 판정이 오면 이 방식으로 보고함. J16-4·J16-5 기준은 바뀌지 않음 |
| 2026-11-29 | J16-8~J16-11: 검증 표본 16건을 사람 판정 대신 ws-cwe-guide T-01에 따른 에이전트 팀(언어별 개발자·검토자·판정자)이 판정 | B가 기준 가이드라인 절차로 판정하기로 정함(2026-11-29). 검증 표본의 판정을 보기 전에 적음 | 오탐 유형 분류의 검증 상태. 이 판정 전까지 유형 분류는 연습 표본의 AI 초안뿐이었음. 대표 수치·오탐 889건은 바뀌지 않음 |
| 2026-11-29 | J17: B5·B6의 기준 버전을 4.20에서 5.0으로 바꿈. J20: 폐기 번호 대응(Juliet CWE-391 케이스 → 252, 도구가 붙인 CWE-377 → 59) | B가 B 작업 전체를 5.0에 맞추기로 정함(2026-11-29). CWE-377 → 59는 B의 기준 가이드라인 ws-cwe-guide와 같음. CWE-391 → 252는 가이드에 처리가 없어 B가 정함. J20은 판정 전에 적음 | 같은 번호 기준 대표 수치(정확 164/439, 매뉴얼 10/22, 행안부 7/17, 공통 6/15)와 기존 케이스 1,285개의 판정은 바뀌지 않음. 하위 케이스가 CWE-500 1개 늘어 563/846 → 563/847, clang-tidy 하위 탐지율 29.3% → 29.2%, (탐색) 하위 포함 시험 가능 항목이 매뉴얼 29 → 31, 행안부 23 → 25, 공통 20 → 22. 관련 CWE 오탐 889건 그대로. 4.20 결과는 커밋 `fa496a9` |
| 2026-11-28 | J17: B5·B6의 CWE 버전 기본값을 '최신'에서 4.20으로 고정 | 4.21·5.0(2026-10-28)이 CWE-391과 CWE-377을 폐기함(`data/cwe/v5.0/cwe_all.csv`의 `status`=Deprecated). 391은 행안부 49의 CWE-754에 '하위'로 맞춘 Juliet 케이스 3개(`static-analysis/juliet_cases.csv`의 `cwe_id`=391 행, `match`=하위, `b2_cwe`=754, `in_mois49`=1, `in_manual44`=0), 377은 clang-tidy 대응표의 mktemp(`static-analysis/clang_tidy_cwe.csv`)에 쓰임. 기본값이 '최신'이면 다시 돌릴 때 결과가 말없이 바뀜 | 없음. 본 실행은 4.20으로 했고, 고정 뒤 다시 돌려 결과 파일이 같음을 확인함. 5.0으로 다시 판정한 결과는 없음(확인 못 함) |
| 2026-11-21 | J13: 대표 수치를 '충족(느슨)'(정확+하위)에서 '같은 번호'(정확만)로 바꿈 | 결과 문서를 처음 쓴 뒤 이 절의 R5를 확인함. R5를 따름 | `docs/정적분석_결과.md` 4·6절. 숫자는 그대로이고 어느 것을 대표로 보느냐만 바뀜. 느슨 기준 수치는 '탐색' |

## 3. 수치 추적표

**CWE 4.21·5.0(2026-11-28 추가)**
- 아래 B2~B4 수치는 4.21·5.0에서도 4.20과 같음.
- 두 버전의 기준값은 근거와 함께 `data/expected_counts.csv`에 추가함.
- 보고 수치 가운데 달라진 것은 해외 참고 사례 CISQ의 크기(138 → 137)뿐임(`data/cwe/version_summary.csv`의 `cisq_size`).
- 보고 수치가 아닌 분류 정보(폐기 CWE, Pillar)도 바뀜. 아래 표에 행을 둠.
- B5·B6 수치는 2026-11-29부터 5.0 기준임(J17·J20). 4.20과 다른 값은 괄호에 4.20 값을 적음.

보고서·README·발표에 쓰는 숫자마다 어느 파일의 어느 값인지, 어떤 명령으로 만들었는지 적습니다. B2~B4 수치는 `analysis/verify_overlap.py`가 다시 계산해 대조합니다(기준값: `data/expected_counts.csv`). '고른 Juliet 케이스'부터 아래의 B5·B6 수치는 `static-analysis/verify_judge.py`가 판정 결과(`detection_by_case.csv`)에서 다른 경로로 다시 세어 대조합니다(기준값: `static-analysis/expected_b6.csv`, 2026-11-26부터). 다만 도구 출력에서 케이스별 판정을 내리는 단계 자체는 다시 하지 않고, 판정 규칙은 작은 예시로만 시험합니다. 'clang-tidy 분석 불가'는 파일 169개이며, 모두 파일 하나짜리 케이스라 케이스 수로도 169개입니다.

| 수치 | 값(버전은 칸 안에 적음. 따로 없으면 4.10 / 4.20) | 파일과 위치 | 만든 명령 |
|---|---|---|---|
| 행안부 49가 참조한 고유 CWE | 61 | `data/mapping_mois49.csv`의 `cwe_ids`를 펼친 수 | `analysis/check_inputs.py` |
| 매뉴얼 44 "중복" 표시 | 25 | `data/mapping_manual44.csv`의 `overlap_flag`=O | `analysis/check_inputs.py` |
| 국내 목록 합집합 | 193 / 219 | `overlap_matrix.csv`에서 `n_sets`>0인 행 수 | `analysis/overlap.py --all-versions` |
| 국내 공통 CWE | 3 / 3 (476·495·496) | `overlap_common.csv` | 같음 |
| 매뉴얼 44 ∩ 행안부 49 | 33 / 33 | `overlap_pairs.csv`의 (매뉴얼 보안약점 44, 행안부 49) 행 `intersection` | 같음 |
| 같은 쌍의 Jaccard | 0.4583 (4.20) | 같은 행 `jaccard` | 같음 |
| 국내 목록 쌍 10개 교집합·합집합·Jaccard(B3 PR 요약 표) | 5.0·4.20 10행 모두 같음. 4.10은 언어별 뷰가 들어간 9행이 다르고 매뉴얼 44 ∩ 행안부 49 행만 같음 | `data/cwe/v<버전>/overlap_pairs.csv`의 `intersection`·`union`·`jaccard`(10행) | `analysis/overlap.py --all-versions`, 표는 이 파일에서 스크립트로 뽑음(2026-12-03) |
| 언어별 뷰 합집합 | 142 / 169 | 버전 폴더의 `cwe_658·659·660.csv` 합집합 | `analysis/verify_overlap.py`가 계산 |
| 언어별 뷰 ∩ 행안부 49 | 15 / 16 | 같음 | 같음 |
| "중복" 표시 중 언어별 뷰 밖 | 10 / 9 | `data/cwe/version_summary.csv` | `analysis/compare_versions.py` |
| 고른 Juliet 케이스 | 1,286 (5.0; 4.20은 1,285) | `static-analysis/juliet_cases.csv` 행 수 | `static-analysis/select_cases.py` |
| CISQ 품질 측정 뷰 크기 | 138 / 138(4.10 / 4.20), 4.21·5.0은 137 | `data/cwe/version_summary.csv`의 `cisq_size` | `analysis/fetch_cwe.py`, `analysis/compare_versions.py` |
| 언어별 뷰 658 / 659 / 660 크기(4.20·4.21·5.0) | 103 / 97 / 84 | `data/cwe/version_summary.csv`의 `size_cwe658`·`size_cwe659`·`size_cwe660` | `analysis/fetch_cwe.py`, `analysis/compare_versions.py` |
| 언어별 뷰 합집합(4.21·5.0) | 169 | `data/cwe/version_summary.csv`의 `view_union` | 같음 |
| 4.21·5.0에서 새로 폐기된 CWE | 377·391·613 | `data/cwe/v4.21/cwe_all.csv`·`v5.0/cwe_all.csv`의 `status`=Deprecated(4.20은 Incomplete) | `analysis/fetch_cwe.py` |
| Pillar가 바뀐 국내 CWE(4.20 → 4.21·5.0, 국내 합집합 219개 전수 대조) | 493·500·582·583·608(664 → 284) | `data/cwe/v4.20/cwe_pillar.csv`와 `v4.21`·`v5.0/cwe_pillar.csv`의 `pillar_id` | 같음 |
| ws-cwe-guide 대조 항목(J18) | 24개 중 24개 같음(B6 2개 포함) | `analysis/cross_check_ws_guide.py` 화면 출력(가이드 커밋 `f70e708`) | `analysis/cross_check_ws_guide.py --guide ../ws-cwe-guide` |
| B6 하위 케이스 847개의 기준 가이드라인 대조(CWE 5.0) | B2 번호에 닿음 559, 어긋남 0, 확인 못 함 288(케이스 CWE가 가이드 197개 밖 202, 가이드 밖 상위를 거침 86) | `analysis/cross_check_ws_guide.py` 화면 출력(가이드 `cwe_197.json`의 `parents`, `static-analysis/juliet_cases.csv`의 `b2_cwe`) | `analysis/cross_check_ws_guide.py --guide ../ws-cwe-guide` |
| 조사 문서 출처 검증(fact-verify, 2026-11-29) | 수정본: 주장 150건: VERIFIED 58 / NEEDS_REVIEW 90 / REJECT 0 / NO_SOURCE 2. [필수] 0, [권고] 201. 첫 판정 59 / 89 / 0 / 2, [권고] 109 (CWE 버전과 무관) | `local/fv/국방시험제도_조사_출처검증보고서.md` 머리말, `local/fv/survey/check_final.txt` 끝줄(둘 다 비공개) | `fv.py report`·`fv.py check --final`(원장 `local/fv/survey/survey.fv.json`) |
| 한계 문서 출처 검증(fact-verify, 2026-11-29) | 개조식 수정본(2026-11-30): 주장 59건: VERIFIED 43 / NEEDS_REVIEW 16 / REJECT 0 / NO_SOURCE 0. [필수] 0, [권고] 100. 이전 수정본 57건: 41 / 16 / 0 / 0, [권고] 98. 첫 판정 47건: 26 / 20 / 1 / 0 (CWE 버전과 무관) | `local/fv/한계_출처검증보고서.md` 머리말, `local/fv/limits/check_final.txt` 끝줄(비공개) | `fv.py report`·`fv.py check --final`(원장 `local/fv/limits/limits.fv.json`) |
| data/README 출처 검증(fact-verify, 2026-11-29) | 수정본: 주장 100건: VERIFIED 86 / NEEDS_REVIEW 14 / REJECT 0 / NO_SOURCE 0. [필수] 0, [권고] 248. 첫 판정 93건: 77 / 15 / 0 / 1 (CWE 버전과 무관) | `local/fv/data_README_출처검증보고서.md` 머리말, `local/fv/datareadme/check_final.txt` 끝줄(비공개) | `fv.py report`·`fv.py check --final`(원장 `local/fv/datareadme/datareadme.fv.json`) |
| 바뀐 부분 출처 재검증(fact-verify, 2026-12-01) | 조사 문서 주장 157건: VERIFIED 65 / NEEDS_REVIEW 91 / REJECT 0 / NO_SOURCE 1, [필수] 0, [권고] 242. 한계 문서 60건: 43 / 17 / 0 / 0, [필수] 0, [권고] 103. data/README 102건: 88 / 14 / 0 / 0, [필수] 0, [권고] 264. 새로 판정한 주장 조사 31·한계 4·data/README 5, REJECT 0 (CWE 버전과 무관) | `local/fv/{survey,limits,datareadme}/check_final.txt` 끝줄, 각 원장의 verdict(비공개) | `fv.py diff` → 새 대화 판정자 → `fv.py check --final`(이전 원장은 `*.fv_20261130.json`으로 보관) |
| 원문 보강 뒤 출처 재검증(fact-verify, 2026-12-02) | 조사 문서 주장 158건: VERIFIED 78 / NEEDS_REVIEW 79 / REJECT 0 / NO_SOURCE 1, [필수] 0. 한계 문서 61건: 47 / 14 / 0 / 0, [필수] 0(CNSSI 1253 구절을 B 결정으로 뺀 뒤. 빼기 전 62건: 48 / 14). data/README는 12-01과 같음(102건: 88 / 14). 원문을 붙인 출처: 논문 4편, MITRE 소식(4.20·4.21·5.0 발표일), ws-cwe-guide 커밋 (CWE 버전과 무관) | `local/fv/{survey,limits}/check_final.txt` 끝줄, 각 원장의 verdict(비공개) | `fv.py attach`·`diff` → 새 대화 판정자 → `fv.py check --final`(이전 원장은 `*.fv_20261202a.json`) |
| 팀 PR 전 출처 재검증(fact-verify, 2026-12-03) | 조사 문서 주장 158건: VERIFIED 78 / NEEDS_REVIEW 79 / REJECT 0 / NO_SOURCE 1, [필수] 0, [권고] 281. data/README 107건: 91 / 16 / 0 / 0, [필수] 0, [권고] 271. 한계 문서는 12-02와 같음(61건: 47 / 14). 이번에 판정한 주장: data/README 6건(VERIFIED 3, NEEDS_REVIEW 3), 조사 문서 1건(C077, 두 번 NEEDS_REVIEW라 B에게 넘김) (CWE 버전과 무관) | `local/fv/{survey,datareadme}/check_final.txt` 끝줄, 각 원장의 verdict(비공개) | `fv.py diff` → `repair_atoms.py` → 새 대화 판정자(이전 판정·prev 없는 사본) → `fv.py check --final`(이전 원장은 `*.fv_20261203*.json`) |
| 남은 B 문서 9개 출처 검증(fact-verify, J23, 2026-12-03) | 판정한 주장 137건: VERIFIED 75 / NEEDS_REVIEW 52 / REJECT 6 / NO_SOURCE 4. 판정 전 범위 안 116건 중 33건은 판정자가 범위 밖으로 돌리고, 판정자가 새 주장 54건을 더함. 문서별 V/NR/REJ/NS: 정적분석_결과 12/3/2/1, static-analysis/README 5/5/0/1, 재현_절차 0/2/0/0, 시연대본 0/2/0/0, 판정기록 25/7/1/0, 검증보고서 9/10/0/1, 에이전트팀_설계 13/4/0/0, 위임규칙 4/1/2/0, AI활용기록 7/18/1/1. 9개 모두 [필수] 0 (CWE 버전과 무관) | `local/fv/<문서>_출처검증보고서.md` 머리말, `local/fv/<문서>/check_final.txt` 끝줄, 각 원장의 verdict·added_by_judge(비공개) | `fv.py extract` → `scope_ext.py`(J23) → 새 대화 판정자 4명 → `apply_judge_9.py` → `fv.py check --final`(판정 전 원장은 `*_v1.fv_before_judge.json`) |
| 남은 B 문서 9개 출처 검증 — 고친 뒤 재판정(fact-verify, J23, 2026-12-03) | 판정한 주장 157건: VERIFIED 100 / NEEDS_REVIEW 55 / REJECT 1 / NO_SOURCE 1. 문서별 V/NR/REJ/NS: 정적분석_결과 16/3/0/0, static-analysis/README 7/7/0/0, 재현_절차 2/2/0/0, 시연대본 0/2/0/0, 판정기록 27/7/0/0, 검증보고서 19/11/0/1, 에이전트팀_설계 13/4/0/0, 위임규칙 6/1/0/0, AI활용기록 10/18/1/0. 이번에 다시 판정한 38건: VERIFIED 23 / NEEDS_REVIEW 3 / REJECT 1 / NO_SOURCE 1 / 범위 밖 10, 판정자가 더한 새 주장 8건: VERIFIED 7 / NEEDS_REVIEW 1. 조사 문서 162건: 82 / 79 / 0 / 1. 모두 [필수] 0 (CWE 버전과 무관) | `local/fv/<문서>_출처검증보고서.md` 머리말, `local/fv/<문서>/<문서>_v2_check_final.txt`·`survey/survey_v3_check_final.txt` 끝줄(비공개) | `fv.py diff` → `repair_carry.py`·`carry_judge_added.py`·`repair_same_id.py`·`repair_by_order.py` → 새 대화 판정자 2명 → `apply_rejudge.py` → `fv.py check --final`(판정 전 원장은 `*_v2.fv_before_judge.json`) |
| 행안부 49의 CWE 61개 추상화 수준(CWE 4.20) | Base 35 · Variant 15 · Class 10 · Compound 1 | `data/cwe/v4.20/cwe_all.csv`의 `abstraction`(번호는 `data/mapping_mois49.csv`의 `cwe_ids`) | 두 파일을 번호로 이어 셈(2026-11-29, 화면 출력) |
| Top 25(2025)의 CWE 25개 추상화 수준(CWE 4.20) | Base 15 · Class 5 · Variant 3 · Pillar 1 · Compound 1 | `data/cwe/v4.20/overlap_matrix.csv`의 `CWE Top 25 (2025)`=1 행의 `abstraction` | 같은 파일을 걸러 셈(2026-11-29, 화면 출력) |
| CWE-1400 뷰가 처음 있는 판 | 4.11(2023-04-27, 범주 22개). 4.10에는 없음 | MITRE `cwec_v4.10.xml.zip`·`cwec_v4.11.xml.zip`의 `View ID="1400"` 유무(저장소 밖 사본, 2026-11-28 받음) | 두 XML을 열어 찾음(2026-11-29). ws-cwe-guide 범위 밖, 가이드로는 확인 못 함 |
| 버전 조사 범위 | 34개 버전(2.9~5.0). 매뉴얼 '중복' 표시 25개 중 뷰 밖 번호 11 → 10 → 9(4.17~5.0) | `data/cwe/version_scan.csv` 행 수와 `manual44_flagged_outside_views` | `analysis/scan_versions.py` |
| (탐색) 매뉴얼 44의 MITRE 매핑 권고(5.0, J19) | Allowed 34, Allowed-with-Review 5, Discouraged 5(119·285·330·400·755) | `data/cwe/v5.0/cwe_mapping_usage.csv`의 `usage`를 `data/mapping_manual44.csv`의 `cwe_ids`에 붙임 | `analysis/mapping_usage.py <cwec_v5.0.xml.zip> 5.0` |
| (탐색) 행안부 49의 MITRE 매핑 권고(5.0, J19) | 번호 61개: Allowed 48, Allowed-with-Review 9, Discouraged 3(119·285·330), Prohibited 1(247. 4.1·4.10·4.20·5.0 XML 모두 Deprecated) | 같은 파일의 `usage`를 `data/mapping_mois49.csv`의 `cwe_ids`에 붙임 | 같음 |
| 4.21·5.0에서 폐기된 CWE 중 B5에 쓰인 것 | CWE-391의 Juliet 하위 케이스 3개(행안부 49의 754 아래, 매뉴얼 44에는 없음) | `static-analysis/juliet_cases.csv`의 `cwe_id`=391 행(`match`=하위, `b2_cwe`=754, `in_mois49`=1, `in_manual44`=0). 5.0 판정에서는 J20으로 252에 대응해 같은 '하위' 분류를 유지함. 폐기 여부는 `data/cwe/v5.0/cwe_all.csv`의 `status` | `static-analysis/select_cases.py`(J17·J20, 5.0에서는 `CASE_MAP`으로 252 대응) |
| B2 매핑 CWE(매뉴얼 보안약점 44 ∪ 행안부 49) | 72 (CWE 버전과 무관) | `data/mapping_manual44.csv`·`data/mapping_mois49.csv`의 `cwe_ids` 합집합 | `analysis/check_inputs.py` |
| B2 정확 케이스 도구별 분석함 / 탐지 / 탐지율 / 정확한 줄 / 오탐 지적(CWE 5.0·4.20 같음) | cppcheck 439 / 58 / 13.2% / 37 / 5, clang-tidy 351 / 95 / 27.1% / 72 / 20, flawfinder 439 / 60 / 13.7% / 45 / 105, 합집합 439 / 164 / 37.4% / 125 / 130 | `static-analysis/results/detection_by_case.csv`를 tool·match=정확으로 센 `analyzable`·`detected`·`exact_line`·`false_positives` | `static-analysis/judge.py --run all-20261129` |
| B2(매뉴얼 보안약점 44 ∪ 행안부 49) 하위 케이스 도구별 분석함 / 탐지 / 탐지율 / 정확한 줄 / 오탐 지적(CWE 5.0) | cppcheck 847 / 167 / 19.7% / 154 / 0, clang-tidy 766 / 224 / 29.2% / 181 / 54(4.20은 765, 29.3%), flawfinder 847 / 330 / 39.0% / 212 / 705, 합집합 847 / 563 / 66.5% / 414 / 759 | `static-analysis/results/detection_by_case.csv`를 tool·match=하위로 센 `analyzable`·`detected`·`exact_line`·`false_positives` | `static-analysis/judge.py --run all-20261129` |
| 판정한 파일 / 실행 건수(CWE 5.0) | 1,306 / 3,918(4.20은 1,304 / 3,912. 더한 실행 `add-20261129` 6건) | `static-analysis/_runs/all-20261129/status.csv` 행 수(커밋하지 않는 파일), `run_log.txt` | `static-analysis/run_tools.py` |
| 케이스 20개 미만인 하위 CWE 수(CWE 5.0) | 21(4.20은 20, 500이 더해짐) | `static-analysis/results/detection_by_cwe.csv`의 match=하위, `cases`<20인 CWE 수 | `static-analysis/judge.py` |
| 두 제도 합집합 CWE: 같은 번호로 시험 가능 / 충족 / 엄격 / (탐색) 충족 | 27 / 11 / 8 / 16 (5.0·4.20 같음) | `static-analysis/results/regime_coverage.csv`의 (두 제도 합집합, 세 도구 합집합) 행 | `static-analysis/judge.py` |
| Juliet에 같은 번호가 있는 B2 CWE / 하위로 이어지는 Juliet CWE / Windows 전용 케이스(CWE 5.0) | 27 / 35 / 158 (4.20은 27 / 34 / 158) | `static-analysis/juliet_summary.csv`, `juliet_cases.csv`의 `platform`=windows 행 수 | `static-analysis/select_cases.py` |
| B6 검산 1단계 예시 / 2단계 재집계 값 수 | 43 / 5,658 (CWE 5.0, 2026-11-29) | `static-analysis/examples/expected_judge.csv` 데이터 행 수, `verify_judge.py` 2단계 출력 | `static-analysis/verify_judge.py` |
| 5.0에서 CWE-59로 대응한 도구 지적(J20 ①) | flawfinder 2건 + clang-tidy 대응표 1행(`insecureAPI.mktemp`) | `_runs/all-20261121/flawfinder/`의 `CWEs`=CWE-377 행, `static-analysis/clang_tidy_cwe.csv`의 `cwe_ids`=377 행 | `static-analysis/judge.py`(`FINDING_MAP`) |
| 세 도구 합집합의 정확 케이스 탐지(B2 = 매뉴얼 보안약점 44 ∪ 행안부 49와 같은 번호) | 164 / 439 (37.4%, 5.0·4.20 같음) | `static-analysis/results/detection_by_case.csv`에서 tool=세 도구 합집합, match=정확 | `static-analysis/judge.py --run all-20261129`(5.0) |
| 세 도구 합집합의 하위 케이스 탐지(B2 번호의 하위 CWE) | 563 / 847 (66.5%, 5.0; 4.20은 563 / 846) | 같은 파일, match=하위 | 같음 |
| 매뉴얼 44 항목: 같은 번호로 시험 가능 / 충족 / 엄격 | 22 / 10 / 7 (5.0·4.20 같음) | `static-analysis/results/regime_coverage.csv`의 (매뉴얼 보안약점 44, 세 도구 합집합) 행 `testable_exact`·`met_exact_any`·`met_exact_half` | 같음 |
| 행안부 49 항목: 같은 번호로 시험 가능 / 충족 / 엄격 | 17 / 7 / 5 (5.0·4.20 같음) | 같은 파일 (행안부 49, 세 도구 합집합) 행 | 같음 |
| 두 제도 공통 CWE: 같은 번호로 시험 가능 / 충족 / 엄격 | 15 / 6 / 4 (5.0·4.20 같음) | 같은 파일 (두 제도 공통, 세 도구 합집합) 행 | 같음 |
| (탐색) 정확+하위로 충족: 매뉴얼 / 행안부 / 공통 | 14 / 10 / 9 (5.0·4.20 같음) | 같은 파일 `met_any` | 같음 |
| 도구별 충족(같은 번호, 한 건이라도): 매뉴얼 44 항목 / 행안부 49 항목 / 두 제도 공통 CWE | cppcheck 8 / 4 / 4, clang-tidy 8 / 5 / 4, flawfinder 2 / 2 / 2 (5.0·4.20 같음) | `static-analysis/results/regime_coverage.csv`의 도구별 행 `met_exact_any`(4.20은 커밋 `fa496a9`의 같은 파일) | `static-analysis/judge.py --run all-20261129` |
| 두 제도 공통 CWE 중 충족·엄격 번호, 한쪽 제도에만 있는 충족 번호 | 충족 78·134·190·416·457·476, 그중 엄격 134·416·457·476, 매뉴얼 44에만 369·415·467·562, 행안부 49에만 242(49번 항목) (5.0·4.20 같음) | `static-analysis/results/b2_cwe_detection.csv`의 세 도구 합집합 행 `in_manual44`·`in_mois49`·`met_exact_any`·`met_exact_half` | 같음 |
| (탐색) 하위 포함으로 더해진 공통 CWE | 119·404·676. 같은 번호 케이스가 119는 없고 404·676은 있으나 탐지 없음 (5.0·4.20 같음) | 같은 파일 세 도구 합집합 행 `met_any`=1·`met_exact_any`=0, `exact_cases` | 같음 |
| (탐색) 하위 포함 시험 가능: 매뉴얼 / 행안부 / 공통 / 두 제도 합집합 | 31 / 25 / 22 / 38 (5.0; 4.20은 29 / 23 / 20 / 36) | 같은 파일 `testable`(세 도구 합집합 행) | 같음 |
| Juliet C/C++로 시험할 수 없는 항목: 매뉴얼 / 행안부 | 13 / 24 (5.0; 4.20은 15 / 26) | 같은 파일의 `items` − `testable`. 케이스 목록만으로 정해지는 수라 '탐색' 아님(GD-5 보충, B 결정 2026-12-03) | 같음 |
| 검증 표본 설계 | 16건 = clang-tidy 8 + flawfinder 8(cppcheck 0). 언어: C 13·C++ 3(`file` 확장자). CWE 4.20 판정에서 뽑았고 5.0 판정에서 다시 뽑아도 같음 | `static-analysis/results/fp_holdout.csv`의 `tool`·`file` 열 | `sample_fp.py --run all-20261129 --set 검증 --exclude results/fp_sample.csv --per-tool 8 --seed 20261126`(출력을 기존 파일과 대조, 2026-11-29) |
| 오탐 연습 표본 | 15건 = 도구마다 5건. CWE 4.20 판정에서 뽑았고 5.0 판정에서 다시 뽑아도 같음 | `static-analysis/results/fp_sample.csv` 행 수와 `tool` 열 | `sample_fp.py --run all-20261129 --per-tool 5 --seed 20261121`(출력을 기존 파일과 대조, 2026-11-29) |
| 검증 표본 16건 개발자·검토자 유형 일치(J16-10) | 16/16, 기준선 13/16. 교차표(행=개발자, 열=검토자) 대각: 위험 함수 이름 기반 13, 값 범위 추론 한계 1, 다른 약점이 관련 CWE로 묶임 2, 나머지 칸 0 (CWE 5.0, 코드북 v1) | `static-analysis/results/fp_holdout_team.csv`의 `role`=C 개발자·C++ 개발자 행과 `role`=검토자 행의 `fp_type` | `static-analysis/j16_agree.py`(같은 계산을 결과 전에 scratchpad에 먼저 작성) |
| (탐색) 검증 표본 16건 T-01 판정 일치 | 15/16(8번 불일치) (CWE 5.0). J16-10에 미리 정한 비교가 아님 | 같은 파일의 `t01` 열 | `static-analysis/j16_agree.py` |
| 검증 표본 16건 최종 판정 | 오탐 14(위험 함수 이름 기반 13, 값 범위 추론 한계 1), 결함 2(다른 약점이 관련 CWE로 묶임: 5·7번) (CWE 5.0) | `fp_holdout.csv`의 `agent_fp_type`, `fp_holdout_team.csv`의 `role`=판정자 행 | 열 값으로 셈 |
| 검증 표본 가이드 예시 기준 재판정(J16-13) | 판정자 최종이 J16-12와 유형 15/16·T-01 16/16 같음(다른 2번은 B가 J16-12 유지로 정함). (탐색) 개발자·검토자 일치 유형 15/16·T-01 16/16 (CWE 5.0, B2 목록 케이스의 관련 CWE 오탐 표본, 코드북 v1, 가이드 커밋 `f70e708`) | `static-analysis/results/fp_holdout_guide.csv`의 `same_as_j16_12`·`same_t01_as_j16_12`·`b_decision`, (탐색) `dev_fp_type`·`reviewer_fp_type`·`dev_t01`·`reviewer_t01` | 열 값으로 셈(2026-11-30) |
| (탐색) 검증 표본 일치도 계수 | 유형 κ 1.000·α 1.000, T-01 κ 0.771·α 0.777 | 같은 파일의 역할별 `fp_type`·`t01` | `vuln-role-review` 스킬 `scripts/agreement.py`(손계산 예시로 시험함) |
| (탐색) 짝 평가 clang-tidy 정확(J21) | 짝 351: P-C 75(21.4%) / P-V 20(5.7%) / P-B 256(72.9%) / P-R 0(0.0%) (CWE 5.0, B2 목록 케이스) | `static-analysis/results/pairwise_by_tool.csv`의 `tool`·`match` 행, 횟수 열과 `*_rate` 열 | `static-analysis/pairwise_eval.py` |
| (탐색) 짝 평가 clang-tidy 하위(J21) | 짝 766: P-C 173(22.6%) / P-V 51(6.7%) / P-B 540(70.5%) / P-R 2(0.3%) (CWE 5.0, B2 목록 케이스) | `static-analysis/results/pairwise_by_tool.csv`의 `tool`·`match` 행, 횟수 열과 `*_rate` 열 | `static-analysis/pairwise_eval.py` |
| (탐색) 짝 평가 cppcheck 정확(J21) | 짝 439: P-C 58(13.2%) / P-V 0(0.0%) / P-B 376(85.6%) / P-R 5(1.1%) (CWE 5.0, B2 목록 케이스) | `static-analysis/results/pairwise_by_tool.csv`의 `tool`·`match` 행, 횟수 열과 `*_rate` 열 | `static-analysis/pairwise_eval.py` |
| (탐색) 짝 평가 cppcheck 하위(J21) | 짝 847: P-C 167(19.7%) / P-V 0(0.0%) / P-B 680(80.3%) / P-R 0(0.0%) (CWE 5.0, B2 목록 케이스) | `static-analysis/results/pairwise_by_tool.csv`의 `tool`·`match` 행, 횟수 열과 `*_rate` 열 | `static-analysis/pairwise_eval.py` |
| (탐색) 짝 평가 flawfinder 정확(J21) | 짝 439: P-C 0(0.0%) / P-V 60(13.7%) / P-B 379(86.3%) / P-R 0(0.0%) (CWE 5.0, B2 목록 케이스) | `static-analysis/results/pairwise_by_tool.csv`의 `tool`·`match` 행, 횟수 열과 `*_rate` 열 | `static-analysis/pairwise_eval.py` |
| (탐색) 짝 평가 flawfinder 하위(J21) | 짝 847: P-C 10(1.2%) / P-V 320(37.8%) / P-B 517(61.0%) / P-R 0(0.0%) (CWE 5.0, B2 목록 케이스) | `static-analysis/results/pairwise_by_tool.csv`의 `tool`·`match` 행, 횟수 열과 `*_rate` 열 | `static-analysis/pairwise_eval.py` |
| (탐색) 짝 평가 세 도구 합집합 정확(J21) | 짝 439: P-C 84(19.1%) / P-V 80(18.2%) / P-B 273(62.2%) / P-R 2(0.5%) (CWE 5.0, B2 목록 케이스) | `static-analysis/results/pairwise_by_tool.csv`의 `tool`·`match` 행, 횟수 열과 `*_rate` 열 | `static-analysis/pairwise_eval.py` |
| (탐색) 짝 평가 세 도구 합집합 하위(J21) | 짝 847: P-C 221(26.1%) / P-V 342(40.4%) / P-B 284(33.5%) / P-R 0(0.0%) (CWE 5.0, B2 목록 케이스) | `static-analysis/results/pairwise_by_tool.csv`의 `tool`·`match` 행, 횟수 열과 `*_rate` 열 | `static-analysis/pairwise_eval.py` |
| (탐색) 짝 평가 clang-tidy·cppcheck의 P-B 비율 범위(J21) | 70.5~85.6%(네 행: clang-tidy 정확·하위, cppcheck 정확·하위. 네 행 모두 P-B가 가장 큼) (CWE 5.0) | 같은 파일 네 행의 `P-B_rate` 열 최소·최대 | `static-analysis/pairwise_eval.py` |
| (탐색) 짝 평가 다른 경로 대조(J21) | 40칸(8묶음 × 짝 수·P-C·P-V·P-B·P-R, 정확·하위 모두) 중 같음 40, 다름 0 (CWE 5.0) | `static-analysis/results/pairwise_crosscheck.csv`의 `same` 열(행 단위 1/0) | `static-analysis/pairwise_crosscheck.py`(짝 원소로 펼쳐 다시 묶는 다른 코드. 저장된 값 하나를 바꾸면 종료 코드 1로 멈춤을 확인, 2026-11-29) |
| (탐색) 짝 평가 독립 기준선(J21-1) | 기대 P-C/P-V/P-R — clang-tidy 정확 89.6/5.4/14.6, 하위 208.5/15.5/37.5; cppcheck 정확 57.3/0.7/4.3, 하위 167.0/0.0/0.0; flawfinder 정확 51.8/8.2/51.8, 하위 205.3/124.7/195.3; 합집합 정확 133.4/30.6/51.4, 하위 335.7/227.3/114.7. 관측 P-C가 기대보다 큰 묶음 1/8(cppcheck 정확, 차이 0.7), 같은 묶음 1/8(cppcheck 하위), P-C가 기대보다 작고 P-V가 기대보다 큰 묶음 6/8(clang-tidy·flawfinder·합집합의 정확·하위) (CWE 5.0, B2 목록 케이스) | `static-analysis/results/pairwise_baseline.csv`의 `*_expected` 열 | `python static-analysis/pairwise_baseline.py`(2026-12-01) |
| (참고, 원문 값) PrimeVul 짝 조건: 취약·고친 함수가 문자열 80% 이상 공유(우리 계산 아님, CWE 버전 무관) | `local/sources/papers/primevul_2403.18624.md`(arXiv v2 kordoc 변환본, 비공개) 짝 평가 절. 결과 문서 5.4 '다른 점'에서 씀 | 없음(원문 인용) |
| 연구도구 페이지 자동 대조(B4 확인) | 4.10·4.20·5.0 × 표 6종: 40,611칸 다름 0, 빠진 행 0. 버전별 요약 66항목(22×3) 다름 0. 고치기 전 5.0은 CERT·CISQ 크기 0(저장소 132·137), 포함 표 227행(저장소 343) | `data/cwe/v{4.10,4.20,5.0}/overlap_*.csv`·`cwe_pillar.csv`·`cwe_all.csv`, `data/cwe/version_summary.csv` | 브라우저 콘솔에서 `await pageVsCsv(["4.10","4.20","5.0"])`(`analysis/page_vs_csv.js`, 2026-12-01) |
| (탐색) flawfinder 오탐 810건의 검사 구성 | 함수 이름 검사 409, 배열 선언 검사 401(`char` 212, `wchar_t` 189) (CWE 5.0, B2 목록 케이스) | `static-analysis/results/fp_by_rule.csv`의 `tool`=flawfinder 행 `rule`·`false_positives` | 열 값으로 셈(2026-11-30). 이 수치를 쓴 결과 문서 6절 4번은 GD 게이트 두 번 보류 뒤 고쳐 B가 통과로 정함(2026-11-30) |
| B2 매핑 에이전트 재추출 일치(J22) | 재추출관 X·Y 각각: 매뉴얼 44 번호 44/44·중복여부 O 25/25 같음, 행안부 49 항목별 CWE 49/49 같음(CWE 61) (CWE 버전과 무관) | `data/recheck/mapping_recheck.csv`의 `same` 열(행 102개, 모두 1) | `analysis/mapping_recheck.py`(입력 `data/recheck/agent_X.json`·`agent_Y.json`) |
| 관련 CWE 오탐 지적 | 889 (cppcheck 5, clang-tidy 74, flawfinder 810; 5.0·4.20 같음) | `static-analysis/results/fp_by_rule.csv`의 `false_positives` 합 | `static-analysis/judge.py --run all-20261129` |
| 시연 케이스 결함 줄 지적(`CWE476_NULL_Pointer_Dereference__int_01`, `docs/B_시연대본.md` 4구간) | cppcheck·clang-tidy가 결함 줄(30행) 지적, flawfinder는 탐지 안 함 (CWE 5.0, 케이스 1개) | `static-analysis/results/detection_by_case.csv`의 해당 `case_id` 행 `tool`·`detected`·`exact_line` | `static-analysis/judge.py --run all-20261129`. 30행은 Juliet 원본 파일의 `printIntLine(*data);` 줄(2026-12-03 확인) |
| clang-tidy 분석 불가 파일 | 169 = Windows 전용 145 + CWE-23·36 C++ 24 (5.0·4.20 같음. 5.0에서 더한 CWE-500 케이스는 분석함) | `static-analysis/_runs/all-20261121/status.csv`(5.0은 `all-20261129`)의 tool=clang-tidy, compile_error=1. 내역은 `platform`·`cwe_id` 열 (커밋하지 않는 파일) | `static-analysis/run_tools.py --all` |

새 수치를 보고서에 넣을 때는 이 표에 한 줄을 더하고, 가능하면 `data/expected_counts.csv`에도 기준값을 넣어 자동으로 대조되게 합니다.
