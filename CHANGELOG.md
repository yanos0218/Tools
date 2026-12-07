# Changelog

이 저장소의 변경 이력. 형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/) 기준. 저장소 공통(구조·CI·표준·문서 규칙)만 이 파일에 적고, 도구별 이력은 각 도구 폴더의 CHANGELOG에 있음.

## [Unreleased]

### Added

- [wcm-check/](wcm-check/README.md) 추가
  - Windows 11의 Windows Connection Manager 서비스 진단·복구 스크립트. 루트 README 도구 목록에 한 줄을 더함.
  - 도구별 이력은 [wcm-check/CHANGELOG.md](wcm-check/CHANGELOG.md) 참고.
- [netmon/](netmon/README.md) 추가
  - Windows 단말의 TCP 연결 시도 실시간 모니터링·실패 원인 기록 스크립트. 루트 README 도구 목록에 한 줄을 더함.
  - 아직 릴리즈 전이고 CI 워크플로는 없음.
  - 도구별 이력은 [netmon/CHANGELOG.md](netmon/CHANGELOG.md) 참고.
- 워크플로 [wcm-check.yml](.github/workflows/wcm-check.yml) 추가
  - `wcm-check/` 변경 시 `windows-latest` 러너에서 PowerShell 구문, UTF-8 BOM, 런처 참조를 검사함. `.md`만 바뀐 커밋은 돌지 않음.
  - [작업 흐름](docs/workflow.md#ci-구조)의 CI 표에도 한 줄을 더함.
- Release 첨부 확인 워크플로 [release-check.yml](.github/workflows/release-check.yml) 추가([.github/scripts/check_release_assets.py](.github/scripts/check_release_assets.py), #85)
  - Release가 게시되면 `<도구>-X.Y.Z.tar.gz`와 `SHA256SUMS`가 있는지, 해시가 맞는지, 묶음 안 버전이 태그와 같은지 확인함.
  - 첨부를 늦게 올린 경우를 위해 몇 번 다시 확인하고, 이미 게시된 Release는 Actions에서 태그를 넣어 수동 실행할 수 있음.

- 저장소 루트에 [.gitattributes](.gitattributes) 추가(#82)
  - `* text=auto eol=lf`로 줄바꿈을 LF로 고정함. 윈도우(`core.autocrlf=true`)에서 받아도 작업 폴더가 CRLF가 되지 않음.
  - `*.cmd text eol=crlf`를 더해 윈도우 배치 파일만 CRLF로 내려받게 함(#96). 저장소에는 LF로 기록됨.
- [docs/writing.md](docs/writing.md) 신설(#56)
  - 개인 설정에만 있던 문서 작성 규칙(음슴체, 목록 줄바꿈, `#N` 뒤 조사, 변경 이력)을 저장소에 둠.
  - 자동 검사가 CI에서 되는 것과 개인 훅에서만 되는 것을 구분해 적음.
- `vulnerability.yml`의 회귀 테스트 단계에 시험 개수 일치 검사 추가([.github/scripts/check_test_count.py](.github/scripts/check_test_count.py), #52)
  - 실행 결과 `PASS=N`이 `vulnerability/README.md`·`CLAUDE.md`에 적힌 개수와 다르면 실패함.
- `docs.yml`에 릴리즈된 CHANGELOG 섹션 불변 검사 추가([.github/scripts/check_changelog.py](.github/scripts/check_changelog.py), #51)
  - 가장 최근 `vulnerability-v*` 태그 시점의 `[X.Y.Z]` 섹션이 바뀌면 실패함. 새 항목은 `[Unreleased]`에만 적음.
- `vulnerability.yml`의 왕복 작업에 러너 기본 설치물(Android SDK·dotnet 등) 정리 단계 추가(`/` 전체 탐색 시간 단축, #29). 왕복 작업 594초에서 410초로 줄었음(정리 71초 포함). 항목별 독립 검증은 정리만 124초 걸리고 이득이 없어 넣지 않음.
- 이슈 양식 [.github/ISSUE_TEMPLATE/](.github/ISSUE_TEMPLATE/)(문제·할 일·research)와 [이슈 규칙](docs/workflow.md#이슈-규칙)(제목 `[툴이름] 제목`, 도구 라벨, 릴리즈별 마일스톤, 큰 작업은 하위 이슈)
- `docs.yml`에 상대 링크 검사 단계 추가([.github/scripts/check_links.py](.github/scripts/check_links.py))
- 이 파일 신설
- [vulnerability/](vulnerability/README.md) 이관
  - 기존 배포본 v1.1.0(2026-11-12)을 옮김. 폴더 이름은 `n2sf-hardening`에서 `vulnerability`로 정함.
  - 도구별 이력은 [vulnerability/CHANGELOG.md](vulnerability/CHANGELOG.md) 참고.
- 저장소 공통 문서(메인)
  - [docs/structure.md](docs/structure.md)에 구조도, 메인·서브 구분, 도구 폴더 규약, 이름 규칙
  - [docs/workflow.md](docs/workflow.md)에 변경 흐름, CI 구조, 새 도구 추가 절차
  - 루트 README에 도구 목록 표(분류·대상 환경·버전·검증)
- 워크플로
  - `docs.yml`은 저장소 전체 markdownlint
  - `vulnerability.yml`은 문법·정적 분석, 회귀 테스트, 실제 서버 환경 시험(항목별 독립 검증, 점검·조치·원복 왕복, 방화벽, 대화형, SNMP)
- 저장소 표준 파일
  - `CLAUDE.md`
  - `.gitignore`(비밀 파일 패턴)
  - `.markdownlint.jsonc`
  - `.github/dependabot.yml`(github-actions, 월 1회)

### Changed

- `vulnerability.yml`이 `vulnerability/`의 `.md`만 바뀐 커밋에서는 실행되지 않게 경로 필터를 고침(#50)
  - 회귀 테스트가 읽는 `vulnerability/docs/items.md`는 계속 포함함. 문서 검사는 docs 워크플로가 맡음.
  - 문서만 바꾼 커밋마다 돌던 약 23분(작업 합계)의 검사를 줄임.
- `vulnerability.yml`의 항목별 독립 검증이 설정 파일 대신 환경변수 `VULN_ALLOW_APT`로 패키지 설치를 허용함(#45). `conf/` 제거에 따라 권한 설정 단계에서 `conf` 폴더도 뺌.
- `vulnerability.yml`에서 항목별 독립 검증을 왕복 작업에서 떼어 별도 작업(`items`)으로 분리함(#29)
  - 두 작업을 동시에 돌려 걸리는 시간을 줄임. 소모 분은 작업 준비 시간만큼 조금 늘어남.
- `vulnerability.yml`의 왕복 작업 제한 시간을 20분에서 30분으로 늘림
  - 항목이 63개로 늘어 항목별 독립 검증이 끝나는 시점이 20분에 걸려 취소됨(2026-11-18 CI 실행 44281566460, 시험 결과는 FAIL=0)
- `vulnerability.yml`의 회귀 테스트 작업 제한 시간을 10분에서 20분으로 늘림
  - 항목이 48개로 늘어 시험이 10분을 넘겨 취소됨(2026-11-16 CI 실행 43890008646, VM 측정 6분 17초)
- [docs/workflow.md](docs/workflow.md)의 Release 제목 규칙을 `[<도구>] vX.Y.Z - 한국어 제목`으로 정하고 제목 길이·내용 기준을 추가함(태그 규칙은 그대로).
- 문서 중복 정리
  - 루트 README의 vulnerability 문서 링크 4개를 도구 README의 문서 목록 링크 하나로 모음.
  - [docs/workflow.md](docs/workflow.md)의 CI 표를 실제 워크플로에 맞추고(링크 검사 추가), vulnerability 시험 내용은 도구 문서로 링크함.
  - 이 파일에서 도구 변경 항목(옵션·항목 수정·이름 변경 등)을 빼고 도구 CHANGELOG에만 둠.
- vulnerability 워크플로
  - 도구별 파일로 분리하고 경로 필터를 추가함(도구 폴더가 바뀔 때만 해당 검사 실행).
  - 항목별 독립 검증·방화벽·대화형·SNMP 시험을 추가하고, 왕복·SNMP 시험은 필수 검사로 올림(`continue-on-error` 제거). 왕복 job은 회귀 테스트와 동시에 실행함(`needs: test` 제거, 약 12분 → 약 6분 예상).
  - CI 테스트 경로를 `/opt/vuln`으로 바꿈. 시험 내용은 [vulnerability/CHANGELOG.md](vulnerability/CHANGELOG.md) 참고.
- 문서 정합성 정리: [docs/structure.md](docs/structure.md)에 용도별 하위 폴더 규약, [docs/workflow.md](docs/workflow.md)에 릴리즈 규칙(태그 `<도구>-vX.Y.Z`)을 추가함. 루트 README의 중복 표를 링크로 바꾸고, CLAUDE.md 읽기 목록에 도구 `docs/`를 넣음.

### Fixed

- docs 링크 검사가 한글 파일명을 처리하지 못해 실패하던 문제(`git ls-files -z`로 변경, #33)
