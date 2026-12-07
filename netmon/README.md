# netmon

Windows 단말에서 나가는 TCP 연결 시도를 실시간으로 지켜보고, 성공·실패와 실패 원인을 화면과 CSV로 남기는 스크립트임. 인터넷 없이 동작함.

## 빠른 시작

기본 모니터링은 일반 권한으로 실행됨. `-FirewallAudit`, `-Pktmon`만 관리자 권한이 필요함.

- [netmon.cmd](netmon.cmd)를 더블클릭하거나 터미널에서 옵션과 함께 실행함.
  - 같은 폴더의 [netmon.ps1](netmon.ps1)을 이번 실행에만 실행 정책을 우회해 실행함. 두 파일이 같은 폴더에 있어야 함.

```powershell
.\netmon.cmd -RemotePort 443 -ProcessName chrome
.\netmon.cmd -FirewallAudit -Pktmon
.\netmon.cmd -Help
```

- 요구 환경은 Windows, PowerShell 5.1 이상임. `-Pktmon`은 Windows 10 1809 이상이 필요함.
- 종료는 Q 키 또는 Ctrl+C임. 창을 X로 닫으면 정리 작업이 생략됨(다음 관리자 실행 때 자동 복구).
- 도움말은 `-Help`, `-h`, `help`, `/?`, `-?` 중 아무거나 씀.

## 옵션

| 구분 | 옵션 | 내용 |
| --- | --- | --- |
| 필터 | `-RemoteAddress` | 목적지 IP. 와일드카드·쉼표 구분 가능 |
| 필터 | `-RemotePort` | 목적지 포트. 쉼표 구분 |
| 필터 | `-ProcessName` | 프로세스 이름. 와일드카드·쉼표 구분 가능 |
| 필터 | `-IncludeLoopback` | 127.0.0.1, `::1` 통신 포함 |
| 필터 | `-IncludeInbound` | 외부에서 들어오는 연결 포함 |
| 필터 | `-IncludeExisting` | 시작 전부터 있던 연결도 표시(통계 제외) |
| 동작 | `-IntervalMs` | 조회 주기. 기본 100, 범위 20~10000 |
| 동작 | `-TimeoutThresholdSec` | 타임아웃 추정 기준(초). 기본 5 |
| 동작 | `-DurationSec` | 지정 시간 뒤 자동 종료. 기본 0(무제한) |
| 동작 | `-Brief` | 화면에는 주요 이벤트만 표시(파일에는 전부 저장) |
| 진단 | `-FirewallAudit` | 방화벽 차단 이벤트로 차단을 확정함. 관리자 필요 |
| 진단 | `-Pktmon` | 패킷 캡처로 실패 원인을 확정함. 관리자 필요 |

진단 옵션은 동시에 하나만 실행할 수 있음(다른 창에서 실행 중이면 거부함). 옵션 없는 기본 모니터링은 동시 실행 가능함.

## 동작 방식

- 연결 테이블을 `iphlpapi.dll`의 `GetExtendedTcpTable`로 조회함. 쓸 수 없는 환경(제한된 언어 모드 등)에서는 `Get-NetTCPConnection`으로 자동 대체함.
  - 대체 모드는 조회가 느려 짧은 연결을 놓칠 수 있음.
- 연결(출발지IP:포트에서 목적지IP:포트)마다 상태 변화를 추적하고, 목적지별로 몇 번째 시도인지 셈.
  - `SYN_SENT`(연결시도), `ESTABLISHED`(연결됨), 종료 단계, `CLOSED`(종료) 순으로 기록함.

## 실패 판정

| 모드 | 판정 근거 | 결과 |
| --- | --- | --- |
| 기본 | `SYN_SENT` 지속 시간 | `TIMEOUT`, `REFUSED` 추정 |
| `-FirewallAudit` | 보안 로그 이벤트 5157 | `BLOCKED` 확정. UDP 차단도 기록 |
| `-Pktmon` | SYN, RST, ICMP 패킷 | `REFUSED`, `UNREACHABLE`, `TIMEOUT`, `CANCELED` 확정. SYN 재전송 횟수 실측 |

- 루프백 통신은 pktmon에 보이지 않아 추정 판정을 유지함.
- 방화벽 이벤트와 패킷 정보가 늦게 도착하면 판정을 정정하고 `판정정정` 이벤트로 남김.

## 출력 파일

실행할 때마다 스크립트 폴더에 새로 만듦. 파일명 앞부분은 옛 이름 `NetMonitor_`를 그대로 씀.

| 파일 | 내용 |
| --- | --- |
| `NetMonitor_yyyyMMdd_HHmmss.csv` | 이벤트 로그. UTF-8(BOM)이라 기록 중에도 Excel로 열 수 있음 |
| `NetMonitor_yyyyMMdd_HHmmss_summary.txt` | 종료 시 목적지별 요약 |
| `NetMonitor_yyyyMMdd_HHmmss_pktmon.txt` | pktmon 원본(`-Pktmon` 사용 시) |
| `NetMonitor.recovery.json` | 진단 옵션이 바꾼 설정의 원복 정보. 정상 종료하면 삭제됨 |

## 시스템 설정 변경

진단 옵션은 실행 중에만 시스템 설정을 바꾸고 종료 시 되돌림.

- `-FirewallAudit`
  - 필터링 플랫폼 연결 실패 감사 정책을 임시로 켬.
  - 수신 차단 이벤트도 보안 로그에 쌓이므로 트래픽이 많은 환경에서 오래 실행하면 다른 보안 기록이 덮어써질 수 있음. 분당 300건 이상이면 경고함.
- `-Pktmon`
  - pktmon 필터는 시스템 전역이라 시작할 때 기존 필터를 모두 지우고 이 도구용 필터를 등록함. 다른 용도로 pktmon을 쓰는 중이면 그 설정이 사라짐.
- 비정상 종료로 원복하지 못하면 다음 관리자 실행 때 자동 복구함.

## 종료 코드

| 코드 | 의미 |
| --- | --- |
| 0 | 정상 종료 |
| 1 | 오류로 중단, 정리 실패, 잘못된 옵션, 관리자 권한 없음, 진단 중복 실행 |

## 검증 상태

- CI는 [netmon.yml](../.github/workflows/netmon.yml)이 `netmon/` 변경 시 `windows-latest`에서 UTF-8 BOM, PowerShell 구문, 런처 참조만 검사함.
  - 실제 모니터링과 `-FirewallAudit`, `-Pktmon` 동작은 CI에서 시험하지 않음. `tests/`도 없음.
- 2026-12-07 PowerShell 구문 검사 통과(오류 0건)
- 2026-12-07 `netmon.cmd -Help` 실행으로 도움말 출력 확인
- 실제 모니터링, `-FirewallAudit`, `-Pktmon` 동작은 미검증임.

## 릴리즈 묶음

Release에는 `netmon-<버전>.zip`과 `SHA256SUMS`를 올림. zip에는 `netmon` 폴더 하나가 들어 있고 [netmon.ps1](netmon.ps1), [netmon.cmd](netmon.cmd), README, CHANGELOG가 있음. 아직 릴리즈된 적은 없음(#103).

- 받아 쓰기
  - zip을 풀어 `netmon.cmd`를 더블클릭하거나 터미널에서 실행함. 두 파일이 같은 폴더에 있어야 함.
- 묶음 만들기
  - 런처 `netmon.cmd`는 윈도우 줄바꿈(CRLF)이어야 함. 루트 `.gitattributes`가 `.cmd`를 CRLF로 내려받게 하므로 묶기 전에 CRLF인지 확인함.
  - `SHA256SUMS`는 `sha256sum` 형식(`<해시>  <파일명>`)으로 씀.
  - Release를 게시하면 release-check가 zip·`SHA256SUMS`의 존재와 해시, zip 안 [netmon.ps1](netmon.ps1)의 `$ScriptVersion`이 태그와 같은지 확인함(#103).
    - 검사가 `$ScriptVersion = '<버전>'` 한 줄을 읽으므로 이 형식을 유지함. 값은 도움말과 시작 화면에도 표시됨.
  - zip 항목 이름의 구분자는 `/`여야 함(zip 규격, #102).
  - zip 만들기(저장소 루트의 PowerShell에서, 윈도우 기본 `tar.exe` 사용)
    - `tar.exe -a -c -f netmon-<버전>.zip netmon`
    - `Compress-Archive`와 .NET `ZipFile.CreateFromDirectory`(PowerShell 5.1)는 `\`로 저장하므로 쓰지 않음.
  - zip 항목 이름 확인(만든 뒤 PowerShell에서). 모두 `netmon/`으로 시작해야 하고 `\`가 있으면 안 됨.
    - `Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::OpenRead((Resolve-Path 'netmon-<버전>.zip')).Entries.FullName`
    - `tar.exe -tf`는 `\`도 `/`로 바꿔 보여 줘서 구분자 확인에는 쓸 수 없음.

## 변경 이력

[CHANGELOG.md](CHANGELOG.md) 참고. 스크립트 동작·옵션 변경과 이 도구 전용 워크플로 변경, 저장소 공통 변경 중 이 도구에 영향이 보이는 것만 적음.
