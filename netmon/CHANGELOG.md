# 변경 이력

## [Unreleased]

### Added

- 단말의 TCP 연결 시도 모니터링 스크립트 [netmon.ps1](netmon.ps1)과 실행용 런처 [netmon.cmd](netmon.cmd) 추가
  - 연결 상태 변화를 추적해 연결 성공·실패와 목적지별 시도 횟수를 화면과 CSV로 기록하고, 종료 시 요약 파일을 만듦.
  - `-FirewallAudit`(방화벽 차단 확정)과 `-Pktmon`(패킷 기반 거부·도달불가·타임아웃·취소 확정, SYN 재전송 실측) 진단 옵션을 제공함.
  - 파일 이름을 `Watch-NetConnection.ps1`, `NetMonitor.cmd`에서 `netmon.ps1`, `netmon.cmd`로 바꿈. 출력 파일명(`NetMonitor_*`)은 그대로임.
