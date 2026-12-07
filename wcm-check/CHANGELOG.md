# 변경 이력

## [Unreleased]

### Changed

- Release 첨부 확인(release-check)이 wcm-check를 검사하게 함(#99)
  - 이전에는 등록되지 않은 도구라 검사 없이 "건너뜀"으로 끝났음. 이제 zip·`SHA256SUMS`의 존재와 해시, zip 안 `$ScriptVersion`이 태그와 같은지 확인함.

### Fixed

- 저장소에서 받은 `wcm-check.cmd`가 LF 줄바꿈이던 문제를 고침(#96)
  - 루트 `.gitattributes`에 `*.cmd text eol=crlf`를 더해 clone·소스 zip으로 받아도 CRLF로 내려받음. Release zip은 처음부터 CRLF였음.

## [0.1.0] - 2026-12-07

### Changed

- 복구를 여러 번 실행하면 처음 상태의 백업이 사라지던 문제를 고침(#95)
  - 백업은 최근 3개 세트와 가장 처음 세트를 남기고 나머지를 삭제함. 이전에는 가장 최근 세트 하나만 남았음.
  - 메뉴 3번(백업 복원)에서 세트가 여럿이면 목록(가장 처음·최신 표시)을 보여주고 번호로 고름. Enter는 최신 세트, 0은 취소.
  - 복원 방식(`reg import` 병합)은 그대로라 백업 이후 새로 생긴 값은 지워지지 않음.

### Fixed

- 진단의 관련 이벤트가 이벤트 메시지에서 서비스 이름을 부분 일치로 찾아, `nsi`가 "Extensible", "Licensing" 같은 단어에도 걸리던 문제를 고침(#94)
  - 이벤트의 `EventData` 값이 체인 서비스 이름·표시 이름과 정확히 같을 때만 관련 이벤트로 셈. 대소문자는 구분하지 않음.
  - 이 PC의 실제 System 로그 90일치(SCM 오류 36건)에서는 옛 방식과 새 방식 모두 0건이라 오탐이 줄어드는 것은 실제 로그로 확인하지 못함.

### Added

- Windows Connection Manager(`Wcmsvc`) 진단·복구 스크립트 [wcm-check.ps1](wcm-check.ps1)과 실행용 런처 [wcm-check.cmd](wcm-check.cmd) 추가
  - 서비스 체인(`rpcss`, `nsiproxy`, `nsi`, `Wcmsvc`, `Ndisuio`, `nativewifip`, `WlanSvc`) 진단, 3단계 복구, 레지스트리 백업·복원 메뉴를 제공함.
- 스크립트 버전 변수 `$ScriptVersion`을 추가하고 메뉴 제목에 표시함(`WCM 진단/복구 메뉴  v0.1.0`)
  - 파일만 받아도 버전을 확인할 수 있음. 버전은 [wcm-check.ps1](wcm-check.ps1)에만 두고 런처 [wcm-check.cmd](wcm-check.cmd)에는 두지 않음.
