# wcm-check

Windows 11에서 Windows Connection Manager(`Wcmsvc`) 서비스가 시작되지 않을 때 원인을 진단하고 단계적으로 복구하는 대화형 스크립트임.

## 빠른 시작

관리자 권한이 필요함. 일반 권한으로 실행하면 UAC 창을 띄워 권한을 올림.

- [wcm-check.cmd](wcm-check.cmd)를 더블클릭함.
  - 같은 폴더의 [wcm-check.ps1](wcm-check.ps1)을 이번 실행에만 실행 정책을 우회해 실행함.
- 직접 실행하려면 관리자 PowerShell에서 아래 명령을 씀.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\wcm-check.ps1
```

- 요구 환경은 Windows 11, PowerShell 5.1 이상임.
- 버전은 메뉴 제목(`WCM 진단/복구 메뉴  v0.1.0`)이나 [wcm-check.ps1](wcm-check.ps1)의 `$ScriptVersion`에서 확인함.
- 스마트 앱 컨트롤·WDAC 때문에 PowerShell이 제한된 언어 모드(ConstrainedLanguage)이면 실행되지 않고 대체 명령(`sc qc`, `net start`)을 안내함.

## 메뉴

| 번호 | 메뉴 | 동작 |
| --- | --- | --- |
| 1 | 진단 | 상태를 보여주고 정상이면 끝냄. 문제가 있으면 복구 여부를 물음(Y/N) |
| 2 | 복구 | 진단 뒤 3단계로 복구하고 복구 전후 비교와 재진단을 보여줌 |
| 3 | 백업 복원 | `.reg` 백업 세트를 골라(기본 최신) 한 번에 복원함 |
| 0 | 종료 | Enter를 누를 때까지 창을 닫지 않음 |

작업이 끝나면 Enter로 메뉴로 돌아감.

## 점검 대상

서비스 체인은 `rpcss` → `nsiproxy`(드라이버) → `nsi` → `Wcmsvc` → `Ndisuio`·`nativewifip` → `WlanSvc`임.

- 진단 항목
  - 서비스 상태와 시작 유형
  - `Wcmsvc`·`WlanSvc`의 의존 서비스 트리
  - 서비스 제어 관리자(SCM) 오류 이벤트와 이벤트 기반 원인 후보 요약
  - 네트워크 어댑터 상태, 비Microsoft 네트워크 구성 요소(VPN·보안 프로그램 등)
  - 재부팅 대기 상태, 시작 지연(타임아웃) 안내
- 판정은 두 가지로 나눔.
  - 문제
    - 복구가 필요한 항목
  - 참고
    - 정상일 수도 있는 항목. 자동으로 바꾸지 않음.

## 복구 단계

변경 예정 목록을 먼저 보여주고 승인(Y/N)을 받은 뒤 진행함. 앞 단계에서 `Wcmsvc`가 정상 실행되면 거기서 멈춤.

| 단계 | 내용 | 승인 |
| --- | --- | --- |
| 1 | 시작 유형 복구(사용 안 함, 중지된 수동 시작 핵심 서비스)와 서비스 시작 | 변경 예정 목록 승인 |
| 2 | `Wcmsvc` 의존 목록을 기본값(`RpcSs`, `NSI`)으로 복원 | 별도 Y/N |
| 3 | DISM `RestoreHealth` 와 SFC `/scannow`. 진행률·경과·남은 시간 표시, S 키를 5초 안에 두 번 누르면 중단 | 별도 Y/N |

## 백업과 로그

- 복구 전에 서비스 레지스트리 키를 `.reg`로 백업함.
  - 위치는 `%TEMP%\WcmRepair`임.
  - 최근 3개 세트와 가장 처음 세트만 남기고 나머지는 삭제함(복구할 때와 실행할 때 정리).
    - 가장 처음 세트는 이 스크립트가 처음 복구하기 전의 상태라, 복구를 여러 번 해도 처음 상태로 돌아갈 수 있음.
    - 세트가 여럿이면 메뉴 3번에서 번호로 고름. 입력 없이 Enter를 누르면 최신 세트를 복원함.
- 복원(메뉴 3)은 `reg import` 병합이라 백업 이후 새로 생긴 값은 지워지지 않음.
- 로그 파일은 만들지 않음.

## 종료 코드

| 코드 | 의미 |
| --- | --- |
| 0 | 정상 종료 |
| 1 | 문제가 남았거나 복구하지 않음, 복원 실패 |
| 2 | 파일로 저장하지 않고 실행해 권한 상승 불가 |
| 3 | 권한 상승 취소·실패, 관리자 권한 없음 |
| 4 | 제한된 언어 모드라 실행 불가 |
| 9 | 예기치 않은 오류 |

## 검증 상태

- CI는 [wcm-check.yml](../.github/workflows/wcm-check.yml)이 구문, UTF-8 BOM, 런처 참조만 검사함(`windows-latest`).
  - 서비스를 고치는 실제 동작은 CI에서 시험하지 않음. `tests/`도 없음.
- 2026-12-07 PowerShell 구문 검사 통과(오류 0건, 함수 54개)
- 2026-12-07 사용자가 보고함(실행 날짜는 기록 없음)
  - 스크립트를 만들 때 정상 상태의 Windows 11 PC에서 메뉴 전체(진단·복구·백업 복원)를 직접 실행해 확인함.
- 장애 상황에서의 복구 동작은 미검증임.
  - 정상 PC에서는 복구 1단계에서 끝나므로 2단계(의존 목록 복원)와 3단계(DISM/SFC)가 실제로 돌았는지는 알 수 없음.
  - 서비스가 중지·사용 안 함이거나 의존 목록이 바뀐 PC에서의 동작도 확인된 바 없음.

## 릴리즈 묶음

Release에는 `wcm-check-<버전>.zip`과 `SHA256SUMS`를 올림. zip에는 `wcm-check` 폴더 하나가 들어 있고 [wcm-check.ps1](wcm-check.ps1), [wcm-check.cmd](wcm-check.cmd), README, CHANGELOG가 있음.

- 받아 쓰기
  - zip을 풀어 `wcm-check.cmd`를 더블클릭함. 두 파일이 같은 폴더에 있어야 함.
- 묶음 만들기
  - 런처 `wcm-check.cmd`는 윈도우 줄바꿈(CRLF)이어야 함. 루트 `.gitattributes`가 `.cmd`를 CRLF로 내려받게 하므로(#96) 묶기 전에 CRLF인지 확인함.
  - `SHA256SUMS`는 `sha256sum` 형식(`<해시>  <파일명>`)으로 씀.
  - Release를 게시하면 release-check가 zip·`SHA256SUMS`의 존재와 해시, zip 안 [wcm-check.ps1](wcm-check.ps1)의 `$ScriptVersion`이 태그와 같은지 확인함(#99).
    - 검사가 `$ScriptVersion = '<버전>'` 한 줄을 읽으므로 이 형식을 유지함.
  - zip 항목 이름의 구분자는 `/`여야 함(zip 규격). v0.1.0 묶음은 `\`(백슬래시)로 만들어져 리눅스·맥에서 풀면 이름이 깨지며, release-check가 이를 경고함(#99).
    - v0.1.0 첨부는 그대로 두고 다음 릴리즈부터 아래 방법으로 만듦(#102).
  - zip 만들기(저장소 루트의 PowerShell에서, 윈도우 기본 `tar.exe` 사용)
    - `tar.exe -a -c -f wcm-check-<버전>.zip wcm-check`
    - `Compress-Archive`와 .NET `ZipFile.CreateFromDirectory`(PowerShell 5.1)는 `\`로 저장하므로 쓰지 않음.
  - zip 항목 이름 확인(만든 뒤 PowerShell에서). 모두 `wcm-check/`로 시작해야 하고 `\`가 있으면 안 됨.
    - `Add-Type -AssemblyName System.IO.Compression.FileSystem; [IO.Compression.ZipFile]::OpenRead((Resolve-Path 'wcm-check-<버전>.zip')).Entries.FullName`
    - `tar.exe -tf`는 v0.1.0 zip의 `\`도 `/`로 바꿔 보여 줘서(2026-12-07 확인) 구분자 확인에는 쓸 수 없음.

## 변경 이력

[CHANGELOG.md](CHANGELOG.md) 참고. 스크립트 동작·메뉴 변경과 이 도구 전용 워크플로 변경, 저장소 공통 변경 중 이 도구에 영향이 보이는 것만 적음.
