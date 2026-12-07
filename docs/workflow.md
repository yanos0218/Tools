# 작업 흐름

변경이 로컬 검사를 거쳐 CI까지 가는 길과, 새 도구를 추가하는 절차를 정리함.

## 변경 흐름

```mermaid
flowchart LR
  A["코드·문서 수정"] --> B["로컬 검사<br/>bash -n · shellcheck · markdownlint"]
  B --> C["문서 동기화<br/>README · CHANGELOG"]
  C --> D["로컬 커밋"]
  D --> E["push (확인 후)"]
  E --> F{"CI"}
  F -- 통과 --> G["완료"]
  F -- 실패 --> H["로그 확인"]
  H --> A
```

## CI 구조

| 워크플로 | 실행 조건(경로) | 검사 내용 |
| --- | --- | --- |
| [docs.yml](../.github/workflows/docs.yml) | `**/*.md`, `.markdownlint.jsonc` 변경 | 저장소 전체 markdownlint, 상대 링크 검사, 릴리즈된 CHANGELOG 섹션 불변 검사(최상위 도구 폴더의 `CHANGELOG.md`를 자동으로 찾고 태그 `<폴더>-v*`와 비교, #101) |
| [wcm-check.yml](../.github/workflows/wcm-check.yml) | `wcm-check/**` 변경(`.md`는 제외) | PowerShell 구문 검사, UTF-8 BOM 검사, 런처 참조 검사. 러너는 `windows-latest`.<br>서비스를 고치는 실제 동작은 시험하지 않음 |
| [netmon.yml](../.github/workflows/netmon.yml) | `netmon/**` 변경(`.md`는 제외) | PowerShell 구문 검사, UTF-8 BOM 검사, 런처 참조 검사. 러너는 `windows-latest`.<br>실제 모니터링과 진단 옵션(방화벽 감사·pktmon)은 시험하지 않음 |
| [release-check.yml](../.github/workflows/release-check.yml) | Release 게시(`published`), 수동 실행 | 배포 묶음(tar.gz 또는 zip)·`SHA256SUMS` 첨부 여부, 해시, 묶음 안 버전이 태그와 같은지(`check_release_assets.py`, #85). 등록된 도구는 vulnerability, wcm-check, netmon.<br>첨부를 나중에 올렸거나 이미 게시된 Release는 Actions에서 태그를 넣어 수동 실행 |
| [vulnerability.yml](../.github/workflows/vulnerability.yml) | `vulnerability/**` 변경(`.md`는 제외하되 회귀 테스트가 읽는 `vulnerability/docs/items.md`는 포함) | 문법·정적 분석·회귀 테스트와 실제 서버 환경 시험(회귀 테스트·왕복·항목별 독립 검증·SNMP, 4개 작업이 동시에 돎).<br>내용은 [운영 참고](../vulnerability/docs/operations.md#운영-참고) 참고 |

- 러너는 대상 환경과 맞춤. vulnerability는 `ubuntu-24.04`(대상 서버와 같은 환경), wcm-check와 netmon은 `windows-latest`.
- push는 `main`만, 브랜치 작업은 PR 이벤트로만 실행함.
- 워크플로마다 `concurrency`, `timeout-minutes`, 경로 필터를 둠. 비공개 저장소의 월 2,000분 한도를 지키기 위함.
- 도구별 워크플로는 해당 폴더가 바뀔 때만 돎. 도구가 늘어도 서로의 검사에 영향이 없음.
- 문서(`.md`)만 바뀐 커밋은 docs 워크플로만 돎. 도구 워크플로가 읽는 문서가 있으면 그 파일만 경로 필터에 다시 넣음(#50).

## 로컬 검사

| 검사 | 명령 | 맥에서 실행 |
| --- | --- | --- |
| 문서 | `npx markdownlint-cli2@latest "**/*.md"` | 가능 |
| 셸 문법 | `bash -n <파일>` | 가능 |
| 셸 정적 분석 | 도구 폴더에서 `shellcheck -S warning <파일>` | 가능 |
| 회귀 테스트 | CI에서만 실행 | 불가(Ubuntu root 필요) |

## 새 도구 추가 절차

1. 도구 폴더를 만들고 `README.md`(입구)와 `CHANGELOG.md`를 씀. 규약은 [저장소 구조](structure.md#도구-폴더-규약) 참고.
2. 코드와 `tests/`를 추가함.
3. `.github/workflows/<도구>.yml`을 만듦. [vulnerability.yml](../.github/workflows/vulnerability.yml)의 경로 필터·`concurrency`·`timeout-minutes`를 따름.
4. 루트 [README.md](../README.md) 도구 목록 표에 한 줄을 추가함.
5. 로컬 검사 후 커밋하고, push한 뒤 `gh run watch <실행ID> --exit-status`로 CI 결과를 확인함.

## 이슈 규칙

발견한 문제는 고치기 전에 Issue부터 남김. 양식은 [.github/ISSUE_TEMPLATE/](../.github/ISSUE_TEMPLATE/)에 있음.

| 항목 | 규칙 |
| --- | --- |
| 제목 | `[툴이름] 제목`. 항목 코드는 제목 앞에 둠(예: `[vulnerability] U-62: 배너 점검 누락`) |
| 접두사 없음 | 도구와 관계없는 조사 이슈(`research` 라벨이 구분함), 저장소 자체를 관리·수정하는 이슈(CI·문서·구조 등). 도구와 관계있는 조사는 `[툴이름]`을 붙임 |
| 라벨 | 종류 `문제`·`할 일`·`research` 중 하나, 도구 `도구:<툴이름>`(도구와 무관한 저장소 공통은 `도구:공통`), 당장 안 하면 `보류` |
| 마일스톤 | 릴리즈마다 `<도구>-vX.Y.Z`를 만들어 그 릴리즈에 들어간 이슈를 배정하고, 배정이 끝난 뒤 닫음 |
| 본문·코멘트 | 음슴체. 문제는 현상·원인·조치·확인, 할 일은 현상·할 일·확인 |
| 커밋 | 본문에 `Refs #N`만 씀. `Closes`는 쓰지 않음(결과 댓글 없이 자동으로 닫힘) |
| 닫기 | CI 통과를 확인한 뒤 구현 결과(커밋, 변경 파일, 실행한 검증 명령과 결과, 미검증 항목, 영향)를 댓글로 남기고 닫음 |
| 큰 작업 | 본문 체크박스 대신 묶음마다 하위 이슈(sub-issue)를 만들어 상위 이슈에 연결하고, 묶음이 끝나면 그 하위 이슈를 닫음 |

## 변경 이력 기록 기준

변경 이력은 도구 CHANGELOG에만 둠. 루트 CHANGELOG는 없음(2026-12-07, #98). 옛 루트 이력은 `git log -- CHANGELOG.md`로 찾음.

| 변경 | 기록 위치 |
| --- | --- |
| 도구의 코드·옵션·동작, 그 도구 전용 워크플로(`.github/workflows/<도구>.yml`)와 시험 | 그 도구 CHANGELOG |
| 저장소 공통 변경이 도구 결과물에 영향을 줌(예: `.gitattributes`로 `.cmd`가 CRLF로 내려받아짐) | 영향받는 도구 CHANGELOG에 그 도구 관점의 결과만 한 줄 |
| 어느 도구에도 영향이 없는 공통 변경(문서 규칙, 이슈 양식, 링크 검사 등) | CHANGELOG에 적지 않음. 이슈(`도구:공통` 라벨)와 커밋으로 남김 |

- 헤더는 일반 헤더(Added·Changed·Fixed)를 쓰고 CI·시험 변경도 같은 헤더에 한 줄로 적음.
- 도구마다 무엇을 적는지는 그 도구 README의 "변경 이력" 절에 한 줄로 둠.
- 공통 변경 커밋은 `docs:`·`ci:`·`chore:`로 쓰고, 이슈에는 `도구:공통` 라벨을 붙여 `gh issue list --label 도구:공통 --state all`로 모아 봄.
- 릴리즈된 `[X.Y.Z]` 섹션은 고치지 않음. 새 항목은 `[Unreleased]`에만 적음([문서 작성 규칙](writing.md#변경-이력과-이슈-글)).
  - CI가 도구 폴더마다 이 규칙을 자동으로 검사함. 도구 폴더 이름과 태그 접두사(`<도구>-vX.Y.Z`)가 같아야 함.

## 릴리즈

릴리즈는 사용자가 요청할 때만 컷하고, 그 사이 변경은 도구 CHANGELOG의 `[Unreleased]`에 쌓음.

| 항목 | 규칙 |
| --- | --- |
| 태그 | `<도구>-vX.Y.Z` (예: `vulnerability-v2.0.0`). 도구마다 버전이 따로 감 |
| 등급 | SemVer. 옵션·경로·설정 비호환은 MAJOR, 기능 추가는 MINOR, 수정은 PATCH |
| CHANGELOG | `[Unreleased]`를 `[X.Y.Z] - 날짜`로 정리(Keep a Changelog, 영문 헤더) |
| Release 제목 | `[<도구>] vX.Y.Z - 한국어 제목` (예: `[vulnerability] v2.0.0 - 구조 개편과 항목별 독립 시험`).<br>태그와 달리 도구 이름을 대괄호로 앞에 두어 목록에서 도구가 먼저 보이게 함.<br>한국어 제목은 이번 릴리즈의 핵심 변화를 명사구로 25자 안팎으로 쓰고, 도구 이름·버전 반복과 괄호 부제는 쓰지 않음 |
| Release 노트 | 한국어 음슴체 |
| 첨부 | 배포 묶음(도구마다 tar.gz 또는 zip)과 SHA256SUMS |
| 첨부 확인 | Release가 게시되면 release-check 워크플로가 첨부·해시·묶음 안 버전을 확인함(사후 감지, #85).<br>`check_release_assets.py`의 `TOOLS`에 등록된 도구(vulnerability, wcm-check, netmon)만 검사하고, 등록되지 않은 도구의 태그는 검사 없이 경고(`::warning::`)로 알림(#99). 새 도구는 첫 릴리즈 전에 `TOOLS`에 한 줄을 추가함.<br>실패하면 첨부를 올린 뒤 Actions의 release-check에서 태그를 넣어 다시 실행함 |
| 확인 | 태그 push와 Release 생성은 사용자 확인 뒤에 함 |
