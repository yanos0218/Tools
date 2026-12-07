# 변경 이력

## [Unreleased]

### Added

- Windows Connection Manager(`Wcmsvc`) 진단·복구 스크립트 [WCM_Check.ps1](WCM_Check.ps1)과 실행용 런처 [WCM_Check.cmd](WCM_Check.cmd) 추가
  - 서비스 체인(`rpcss`, `nsiproxy`, `nsi`, `Wcmsvc`, `Ndisuio`, `nativewifip`, `WlanSvc`) 진단, 3단계 복구, 레지스트리 백업·복원 메뉴를 제공함.
