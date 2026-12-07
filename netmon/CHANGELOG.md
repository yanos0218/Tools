# 변경 이력

## [Unreleased]

## [0.1.0] - 2026-12-07

### Added

- 단말의 TCP 연결 시도 모니터링 스크립트 [netmon.ps1](netmon.ps1)과 실행용 런처 [netmon.cmd](netmon.cmd) 추가
  - 연결 상태 변화를 추적해 연결 성공·실패와 목적지별 시도 횟수를 화면과 CSV로 기록하고, 종료 시 요약 파일을 만듦.
  - `-FirewallAudit`(방화벽 차단 확정)과 `-Pktmon`(패킷 기반 거부·도달불가·타임아웃·취소 확정, SYN 재전송 실측) 진단 옵션을 제공함.
  - 파일 이름을 `Watch-NetConnection.ps1`, `NetMonitor.cmd`에서 `netmon.ps1`, `netmon.cmd`로 바꿈. 출력 파일명(`NetMonitor_*`)은 그대로임.
- 스크립트 버전 표기 `$ScriptVersion`(`0.1.0`)을 추가하고 도움말과 시작 화면에 표시함(#103)
  - release-check가 릴리즈 zip 안 [netmon.ps1](netmon.ps1)의 이 값을 태그와 비교함. `check_release_assets.py`의 `TOOLS`에 netmon을 등록함.
- 이 도구 전용 워크플로 [netmon.yml](../.github/workflows/netmon.yml) 추가(#100)
  - `netmon/` 변경 시 `windows-latest`에서 UTF-8 BOM, PowerShell 구문, 런처 참조를 검사함. 실제 모니터링과 진단 옵션은 시험하지 않음.
