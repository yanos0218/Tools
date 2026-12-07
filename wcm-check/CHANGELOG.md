# 변경 이력

## [Unreleased]

### Fixed

- 진단의 관련 이벤트가 이벤트 메시지에서 서비스 이름을 부분 일치로 찾아, `nsi`가 "Extensible", "Licensing" 같은 단어에도 걸리던 문제를 고침(#94)
  - 이벤트의 `EventData` 값이 체인 서비스 이름·표시 이름과 정확히 같을 때만 관련 이벤트로 셈. 대소문자는 구분하지 않음.
  - 이 PC의 실제 System 로그 90일치(SCM 오류 36건)에서는 옛 방식과 새 방식 모두 0건이라 오탐이 줄어드는 것은 실제 로그로 확인하지 못함.

### Added

- Windows Connection Manager(`Wcmsvc`) 진단·복구 스크립트 [wcm-check.ps1](wcm-check.ps1)과 실행용 런처 [wcm-check.cmd](wcm-check.cmd) 추가
  - 서비스 체인(`rpcss`, `nsiproxy`, `nsi`, `Wcmsvc`, `Ndisuio`, `nativewifip`, `WlanSvc`) 진단, 3단계 복구, 레지스트리 백업·복원 메뉴를 제공함.
