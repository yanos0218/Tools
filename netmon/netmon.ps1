#Requires -Version 5.1
<#
.SYNOPSIS
    단말기의 TCP 통신 시도 과정을 실시간으로 모니터링하고 CSV 파일로 저장합니다. (오프라인 동작)

.DESCRIPTION
    [기본 모니터링]
    - Windows 기본 API(iphlpapi.dll GetExtendedTcpTable)로 TCP 연결 테이블을 조회합니다.
      (API 사용 불가 환경 - 예: Constrained Language Mode - 에서는 Get-NetTCPConnection 으로 자동 대체)
    - 연결 단위(출발지IP:포트 -> 목적지IP:포트)로 상태 변화를 추적합니다.
        SYN_SENT(연결시도) -> ESTABLISHED(연결됨) -> FIN_WAIT/TIME_WAIT ... -> CLOSED(종료)
    - 목적지(IP:포트) 기준으로 몇 번째 연결 시도인지 카운트합니다.
    - 실행할 때마다 스크립트 폴더에 새 로그 파일(NetMonitor_yyyyMMdd_HHmmss.csv)과
      종료 시 요약(NetMonitor_yyyyMMdd_HHmmss_summary.txt)을 생성합니다.

    [실패 판정]
      기본       : SYN_SENT 지속 시간으로 추정 (TIMEOUT / REFUSED)
      -FirewallAudit : Windows 방화벽(WFP) 차단 이벤트(보안로그 5157)로 BLOCKED 확정, UDP 차단도 기록
      -Pktmon        : 실제 패킷(SYN/RST/ICMP)으로 REFUSED / UNREACHABLE / TIMEOUT / CANCELED 확정,
                       SYN 재전송 횟수 실측

.PARAMETER IntervalMs
    연결 테이블 조회 주기(ms). 기본 100.
.PARAMETER RemoteAddress
    목적지 IP 필터 (와일드카드 가능, 쉼표 구분). 예: 10.0.0.5, 192.168.1.*
.PARAMETER RemotePort
    목적지 포트 필터 (쉼표 구분). 예: 443,8080
.PARAMETER ProcessName
    프로세스 이름 필터 (와일드카드 가능, 쉼표 구분). 예: chrome, java*
.PARAMETER TimeoutThresholdSec
    추정 판정 기준. SYN_SENT 로 이 시간(초) 이상 머물다 사라지면 TIMEOUT. 기본 5.
.PARAMETER DurationSec
    지정 시간(초) 후 자동 종료. 0 = 무제한(기본).
.PARAMETER IncludeLoopback
    127.0.0.1 / ::1 통신도 포함.
.PARAMETER IncludeInbound
    외부에서 들어오는(수신) 연결도 포함. 기본은 단말기에서 나가는(송신) 연결만.
.PARAMETER IncludeExisting
    모니터링 시작 시점에 이미 존재하던 연결도 표시/추적. (통계에는 포함하지 않음)
.PARAMETER Brief
    화면에는 시도/재전송/성공/실패 계열 이벤트만 표시. (파일에는 모든 이벤트 저장)
.PARAMETER FirewallAudit
    [관리자 필요] Windows 방화벽 감사(필터링 플랫폼 연결 - 실패)를 실행 중에만 켜고,
    차단 이벤트(5157)를 실시간으로 기록합니다. 종료 시 원래 감사 설정으로 복원합니다.
.PARAMETER Pktmon
    [관리자 필요] Windows 기본 패킷 모니터(pktmon)로 SYN/RST/ICMP 패킷만 캡처하여
    실패 원인을 확정하고 SYN 재전송 횟수를 실측합니다. 종료 시 캡처/필터를 정리합니다.
    (루프백 통신은 pktmon 으로 보이지 않으므로 추정 판정 유지)

.PARAMETER Help
    사용 가능한 옵션 요약을 표시하고 종료합니다. (-Help, -h, help, /?, -? 모두 가능)

.EXAMPLE
    .\netmon.ps1
.EXAMPLE
    .\netmon.ps1 -RemoteAddress 10.10.1.* -RemotePort 443,8443 -Brief
.EXAMPLE
    .\netmon.ps1 -FirewallAudit -Pktmon      (관리자 PowerShell)
.EXAMPLE
    .\netmon.ps1 -Help
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateRange(20, 10000)]
    [int]$IntervalMs = 100,

    [string[]]$RemoteAddress,

    [string[]]$RemotePort,

    [string[]]$ProcessName,

    [ValidateRange(1, 120)]
    [int]$TimeoutThresholdSec = 5,

    [ValidateRange(0, 2147483647)]
    [int]$DurationSec = 0,

    [switch]$IncludeLoopback,
    [switch]$IncludeInbound,
    [switch]$IncludeExisting,
    [switch]$Brief,
    [switch]$FirewallAudit,
    [switch]$Pktmon,

    [Alias('h')]
    [switch]$Help,

    # help, /?, -? 처럼 옵션 형식이 아닌 인자와 잘못 입력한 옵션을 받아서 안내하기 위한 용도
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = 'Stop'

# 이 스크립트의 버전. 릴리즈 때 CHANGELOG.md 의 버전과 함께 고친다. 도움말과 시작 화면에 표시된다.
$ScriptVersion = '0.1.0'

# ============================================================
#  도움말
# ============================================================
function Show-Usage {
    $text = @'
netmon.ps1 v__VER__ - TCP 연결 시도 실시간 모니터링 (오프라인 동작)

사용법
  .\netmon.ps1 [옵션]
  netmon.cmd [옵션]

필터
  -RemoteAddress <IP,...>      목적지 IP (와일드카드 가능)        예) 10.0.0.5,192.168.1.*
  -RemotePort <포트,...>       목적지 포트                        예) 443,8080
  -ProcessName <이름,...>      프로세스 이름 (와일드카드 가능)    예) chrome,java*
  -IncludeLoopback             127.0.0.1 / ::1 통신 포함
  -IncludeInbound              외부에서 들어오는 연결 포함
  -IncludeExisting             시작 전부터 있던 연결도 표시 (통계 제외)

동작
  -IntervalMs <ms>             조회 주기 (기본 100, 범위 20~10000)
  -TimeoutThresholdSec <초>    타임아웃 추정 기준 (기본 5)
  -DurationSec <초>            지정 시간 후 자동 종료 (기본 0 = 무제한)
  -Brief                       화면에 주요 이벤트만 표시 (파일에는 전부 저장)

정밀 진단 (관리자 권한 필요, 동시에 하나만 실행 가능)
  -FirewallAudit               Windows 방화벽 차단 이벤트로 '방화벽차단' 확정
                               (수신 차단도 보안 로그에 기록되므로 장시간 사용 시 보안 로그 용량 주의)
  -Pktmon                      패킷 캡처로 거부/도달불가/타임아웃/취소 확정, SYN 재전송 실측

기타
  -Help, -h, help, /?, -?      이 도움말 표시
  Get-Help .\netmon.ps1 -Full     상세 도움말

출력 (스크립트 폴더에 실행할 때마다 새로 생성)
  NetMonitor_yyyyMMdd_HHmmss.csv               이벤트 로그
  NetMonitor_yyyyMMdd_HHmmss_summary.txt       종료 시 목적지별 요약
  NetMonitor_yyyyMMdd_HHmmss_pktmon.txt        pktmon 원본 (-Pktmon 사용 시)

상태 값
  SYN_SENT 연결시도   ESTABLISHED 연결됨   FIN_WAIT/TIME_WAIT 등 종료단계   CLOSED 종료
  TIMEOUT 응답없음    REFUSED 거부         BLOCKED 방화벽차단
  UNREACHABLE 도달불가  CANCELED 시도취소

종료
  Q 키 또는 Ctrl+C  (창을 X 로 닫으면 정리 작업이 생략됨 -> 다음 관리자 실행 시 자동 복구)
  종료 코드: 0 = 정상, 1 = 오류로 중단 또는 정리 실패

예시
  .\netmon.ps1
  .\netmon.ps1 -RemotePort 443,8080 -Brief
  .\netmon.ps1 -RemoteAddress 10.10.1.* -DurationSec 600
  .\netmon.ps1 -FirewallAudit -Pktmon          (관리자 PowerShell)
'@
    $text = $text.Replace('__VER__', $ScriptVersion)
    foreach ($line in ($text -split "`r?`n")) {
        if ($line -and $line -notmatch '^\s') { Write-Host $line -ForegroundColor Cyan }
        else { Write-Host $line }
    }
}

$HelpTokens = @('help', '-help', '--help', '/help', '?', '/?', '-?', '/h', '-h')
if ($ExtraArgs) {
    $unknown = @($ExtraArgs | Where-Object { $HelpTokens -notcontains $_.ToLower() })
    if ($unknown.Count -gt 0) {
        Write-Host ('알 수 없는 옵션 또는 값: {0}' -f ($unknown -join ' ')) -ForegroundColor Red
        Write-Host '사용 가능한 옵션 확인: .\netmon.ps1 -Help' -ForegroundColor Yellow
        exit 1
    }
    $Help = $true
}
if ($Help) {
    Show-Usage
    exit 0
}

# ============================================================
#  필터 인자 정규화
#  powershell -File (netmon.cmd 포함) 로 실행하면 "a,b" 가 배열이 아닌 문자열 하나로 전달되므로 직접 분리
# ============================================================
function Split-ArgList([string[]]$values) {
    if (-not $values) { return @() }
    return @($values | ForEach-Object { $_ -split '[,;\s]+' } | Where-Object { $_ -ne '' })
}
$RemoteAddress = Split-ArgList $RemoteAddress
$ProcessName   = Split-ArgList $ProcessName
$portList = @()
foreach ($p in (Split-ArgList $RemotePort)) {
    $n = 0
    if (-not [int]::TryParse($p, [ref]$n) -or $n -lt 1 -or $n -gt 65535) { throw ('잘못된 포트 값: {0}' -f $p) }
    $portList += $n
}
[int[]]$PortFilter = $portList

# ============================================================
#  경로 / 권한
# ============================================================
$ScriptDir = $PSScriptRoot
if (-not $ScriptDir) { $ScriptDir = (Get-Location).Path }
$RecoveryPath = Join-Path $ScriptDir 'NetMonitor.recovery.json'

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
               [Security.Principal.WindowsBuiltInRole]::Administrator)

if (($FirewallAudit -or $Pktmon) -and -not $IsAdmin) {
    Write-Host '-FirewallAudit / -Pktmon 옵션은 관리자 권한이 필요합니다.' -ForegroundColor Red
    Write-Host '  PowerShell 을 "관리자 권한으로 실행" 하거나, netmon.cmd 를 우클릭 > 관리자 권한으로 실행 하세요.' -ForegroundColor Red
    exit 1
}

# ============================================================
#  진단 모드 단일 실행 보장
#  - 진단 옵션(-FirewallAudit/-Pktmon) 실행 중에는 시스템 전역 뮤텍스를 보유
#  - 뮤텍스가 존재 = 진단 실행이 살아 있음 (프로세스가 죽으면 OS 가 자동 해제)
# ============================================================
$DiagMutexName  = 'Global\NetMonitor_Diagnostic'
$DiagMutex      = $null
$DiagMutexOwned = $false

function Test-DiagRunning {
    # 다른 프로세스가 진단 모드로 실행 중인지 확인
    [System.Threading.Mutex]$m = $null
    try {
        if ([System.Threading.Mutex]::TryOpenExisting($DiagMutexName, [ref]$m)) {
            $m.Dispose()
            return $true
        }
        return $false
    } catch [System.UnauthorizedAccessException] {
        return $true    # 존재하지만 권한이 없음 (관리자 프로세스가 보유 중)
    }
}

if ($FirewallAudit -or $Pktmon) {
    $DiagMutex = New-Object System.Threading.Mutex($false, $DiagMutexName)
    try { $DiagMutexOwned = $DiagMutex.WaitOne(0) }
    catch [System.Threading.AbandonedMutexException] { $DiagMutexOwned = $true }
    if (-not $DiagMutexOwned) {
        $DiagMutex.Dispose()
        Write-Host '다른 창에서 -FirewallAudit / -Pktmon 진단 모니터링이 이미 실행 중입니다.' -ForegroundColor Red
        Write-Host '  진단 옵션은 동시에 하나만 실행할 수 있습니다. (옵션 없는 기본 모니터링은 동시 실행 가능)' -ForegroundColor Red
        exit 1
    }
}

# ============================================================
#  TCP 테이블 조회 API (iphlpapi.dll) - 실패 시 Get-NetTCPConnection 사용
# ============================================================
$TcpApiSource = @'
using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;

namespace NetMon
{
    public class TcpRow
    {
        public string Key;
        public string LocalAddress;
        public int    LocalPort;
        public string RemoteAddress;
        public int    RemotePort;
        public string State;
        public int    OwningProcess;
    }

    public static class TcpTable
    {
        [DllImport("iphlpapi.dll", SetLastError = true)]
        static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder,
                                               int ulAf, int tableClass, uint reserved);

        const int AF_INET = 2, AF_INET6 = 23, TCP_TABLE_OWNER_PID_ALL = 5;
        const uint ERROR_INSUFFICIENT_BUFFER = 122;

        static readonly string[] States = {
            "Unknown", "Closed", "Listen", "SynSent", "SynReceived", "Established",
            "FinWait1", "FinWait2", "CloseWait", "Closing", "LastAck", "TimeWait", "DeleteTCB" };

        static int Port(int raw)    { return ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF); }
        static string StateName(int s) { return (s >= 0 && s < States.Length) ? States[s] : ("State" + s); }

        static IntPtr Fetch(int af)
        {
            int size = 0;
            for (int i = 0; i < 5; i++)
            {
                uint r = GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
                if (r != 0 && r != ERROR_INSUFFICIENT_BUFFER) throw new System.ComponentModel.Win32Exception((int)r);
                size += 8192;
                IntPtr buf = Marshal.AllocHGlobal(size);
                r = GetExtendedTcpTable(buf, ref size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
                if (r == 0) return buf;
                Marshal.FreeHGlobal(buf);
                if (r != ERROR_INSUFFICIENT_BUFFER) throw new System.ComponentModel.Win32Exception((int)r);
            }
            throw new InvalidOperationException("GetExtendedTcpTable: table size keeps changing");
        }

        static void Add(List<TcpRow> list, string la, int lp, string ra, int rp, int st, int pid)
        {
            TcpRow row = new TcpRow();
            row.LocalAddress = la;  row.LocalPort = lp;
            row.RemoteAddress = ra; row.RemotePort = rp;
            row.State = StateName(st); row.OwningProcess = pid;
            row.Key = la + "|" + lp + "|" + ra + "|" + rp;
            list.Add(row);
        }

        public static TcpRow[] GetAll()
        {
            List<TcpRow> list = new List<TcpRow>(512);

            // IPv4 : MIB_TCPROW_OWNER_PID (24 bytes)
            IntPtr buf = Fetch(AF_INET);
            try
            {
                int n = Marshal.ReadInt32(buf);
                for (int i = 0; i < n; i++)
                {
                    IntPtr p = new IntPtr(buf.ToInt64() + 4 + (long)i * 24);
                    int  st  = Marshal.ReadInt32(p, 0);
                    uint la  = (uint)Marshal.ReadInt32(p, 4);
                    int  lp  = Marshal.ReadInt32(p, 8);
                    uint ra  = (uint)Marshal.ReadInt32(p, 12);
                    int  rp  = Marshal.ReadInt32(p, 16);
                    int  pid = Marshal.ReadInt32(p, 20);
                    Add(list, new IPAddress(la).ToString(), Port(lp), new IPAddress(ra).ToString(), Port(rp), st, pid);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }

            // IPv6 : MIB_TCP6ROW_OWNER_PID (56 bytes)
            buf = Fetch(AF_INET6);
            try
            {
                int n = Marshal.ReadInt32(buf);
                byte[] b = new byte[16];
                for (int i = 0; i < n; i++)
                {
                    IntPtr p = new IntPtr(buf.ToInt64() + 4 + (long)i * 56);
                    Marshal.Copy(p, b, 0, 16);
                    string la = new IPAddress(b).ToString();
                    int lp = Marshal.ReadInt32(p, 20);
                    Marshal.Copy(new IntPtr(p.ToInt64() + 24), b, 0, 16);
                    string ra = new IPAddress(b).ToString();
                    int rp  = Marshal.ReadInt32(p, 44);
                    int st  = Marshal.ReadInt32(p, 48);
                    int pid = Marshal.ReadInt32(p, 52);
                    Add(list, la, Port(lp), ra, Port(rp), st, pid);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }

            return list.ToArray();
        }
    }
}
'@

$UseApi = $false
$ApiError = ''
try {
    if (-not ('NetMon.TcpTable' -as [type])) { Add-Type -TypeDefinition $TcpApiSource -Language CSharp }
    [void][NetMon.TcpTable]::GetAll()
    $UseApi = $true
} catch {
    $ApiError = $_.Exception.Message
}

# ============================================================
#  상태 / 이벤트 정의
# ============================================================
$StdState = @{
    SynSent     = 'SYN_SENT'
    SynReceived = 'SYN_RECEIVED'
    Established = 'ESTABLISHED'
    FinWait1    = 'FIN_WAIT_1'
    FinWait2    = 'FIN_WAIT_2'
    CloseWait   = 'CLOSE_WAIT'
    Closing     = 'CLOSING'
    LastAck     = 'LAST_ACK'
    TimeWait    = 'TIME_WAIT'
    Closed      = 'CLOSED'
    DeleteTCB   = 'DELETE_TCB'
}

# Stat = 이 이벤트가 최종 판정일 때 증가시킬 통계 필드
$Kinds = @{
    ATTEMPT   = @{ Label = '연결시도';   Color = 'Yellow';      Stat = '' }
    RETRY     = @{ Label = '재전송';     Color = 'DarkYellow';  Stat = '' }
    CONNECTED = @{ Label = '연결성공';   Color = 'Green';       Stat = '' }
    STATE     = @{ Label = '상태변경';   Color = 'Cyan';        Stat = '' }
    CLOSED    = @{ Label = '연결종료';   Color = 'DarkGray';    Stat = '' }
    EXISTING  = @{ Label = '기존연결';   Color = 'Gray';        Stat = '' }
    PKT       = @{ Label = '패킷';       Color = 'DarkCyan';    Stat = '' }
    RECLASS   = @{ Label = '판정정정';   Color = 'White';       Stat = '' }
    TIMEOUT   = @{ Label = '타임아웃';   Color = 'Red';         Stat = 'Timeout' }
    REFUSED   = @{ Label = '연결거부';   Color = 'Magenta';     Stat = 'Refused' }
    BLOCKED   = @{ Label = '방화벽차단'; Color = 'Red';         Stat = 'Blocked' }
    UNREACH   = @{ Label = '도달불가';   Color = 'Red';         Stat = 'Unreach' }
    CANCELED  = @{ Label = '시도취소';   Color = 'DarkMagenta'; Stat = 'Canceled' }
}
$BriefHidden = @('STATE', 'CLOSED', 'EXISTING')

$CsvColumns = @('시간', '상태', '이벤트', '방향', '프로토콜', '프로세스', 'PID',
                '출발지IP', '출발지포트', '목적지IP', '목적지포트',
                '시도횟수', 'SYN재전송', '경과ms', '비고')

$ExitedProcLabel = '(종료됨)'

# Windows SYN 최대 재전송 횟수 (기본 2회 -> 3s, 9s 재전송 후 21s 에 포기)
$MaxSynRetrans = 2
try {
    $v = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name TcpMaxConnectRetransmissions -ErrorAction Stop).TcpMaxConnectRetransmissions
    if ($v -ge 0 -and $v -le 255) { $MaxSynRetrans = [int]$v }
} catch { }

# 방화벽 감사: 필터링 플랫폼 연결 (Filtering Platform Connection) 하위 범주 GUID - 언어와 무관
$FwAuditGuid = '{0CCE9226-69AE-11D9-BED3-505054503030}'

# 실패 판정 보류 시간: 방화벽 이벤트/패킷 정보가 도착할 때까지 대기
$GraceMs = 0
if ($FirewallAudit -or $Pktmon) { $GraceMs = 1500 }

# ============================================================
#  출력 파일 준비 - 실행할 때마다 스크립트 폴더에 새 파일 생성
# ============================================================
$stamp    = Get-Date -Format 'yyyyMMdd_HHmmss'
$baseName = 'NetMonitor_{0}' -f $stamp
$seq = 1
while ((Test-Path -LiteralPath (Join-Path $ScriptDir "$baseName.csv")) -or
       (Test-Path -LiteralPath (Join-Path $ScriptDir "${baseName}_summary.txt"))) {
    $baseName = 'NetMonitor_{0}_{1}' -f $stamp, $seq
    $seq++
}
$OutputPath  = Join-Path $ScriptDir "$baseName.csv"
$SummaryPath = Join-Path $ScriptDir "${baseName}_summary.txt"
$PktRawPath  = Join-Path $ScriptDir "${baseName}_pktmon.txt"
$PktErrPath  = Join-Path $ScriptDir "${baseName}_pktmon_err.txt"

# UTF-8(BOM) + 공유 모드: 기록 중에도 Excel/메모장으로 열람 가능
$fileStream = New-Object System.IO.FileStream($OutputPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
$Writer     = New-Object System.IO.StreamWriter($fileStream, (New-Object System.Text.UTF8Encoding($true)))
$Writer.AutoFlush = $true
$Writer.WriteLine(($CsvColumns -join ','))

# ============================================================
#  내부 상태
# ============================================================
function New-StatObject([string]$dest) {
    return [pscustomobject]@{
        Dest = $dest; Attempts = 0; Connected = 0; Timeout = 0; Refused = 0
        Blocked = 0; Unreach = 0; Canceled = 0; Closed = 0
        Processes = (New-Object 'System.Collections.Generic.HashSet[string]')
    }
}

$Tracked       = @{}                                                     # key -> 연결 정보
$Pending       = New-Object 'System.Collections.Generic.List[object]'    # 사라졌지만 실패 판정 보류 중
$FailedRecords = @{}                                                     # key -> 최근 실패 판정 (사후 정정용)
$Ignored       = New-Object 'System.Collections.Generic.HashSet[string]' # 필터 제외/기존 연결
$DestStats     = @{}                                                     # 목적지 -> 통계
$Totals        = New-StatObject 'TOTAL'
$Scan          = [pscustomobject]@{ Count = 0; TotalMs = 0.0; MaxMs = 0.0; Failures = 0; LastError = '' }
$ProcCache     = @{}
$ProcCacheReset = Get-Date
$StartTime     = Get-Date

# 방화벽 감사 상태
$Fw = [pscustomobject]@{
    Enabled = $false; Original = -1; Changed = $false; LastId = [long]0; LastPoll = [datetime]::MinValue
    Events = 0; Errors = 0; LastError = ''; PolicyWarning = ''
    LogMaxMB = 0; LogMode = ''; RateCheckTime = [datetime]::MinValue; RateCheckEvents = 0
    PeakPerMin = 0.0; RateWarned = $false; StartTime = $null
}
$FwRateWarnPerMin = 300   # 분당 이 이상 5157 이 기록되면 보안 로그 덮어쓰기 위험 경고
$RecentBlocks = @{}

# pktmon 상태
$Pkt = [pscustomobject]@{
    Started = $false; Proc = $null; Stream = $null; Pos = [long]0; Partial = ''
    Encoding = $null; EncodingChecked = $false; Lines = 0; Packets = 0
}
$PktInfo  = @{}   # key(로컬|로컬포트|원격|원격포트) -> 패킷 집계
$PktSeen  = @{}   # 중복 패킷 제거
$LocalAddrs = New-Object 'System.Collections.Generic.HashSet[string]'
$PktTcpRegex = [regex]'(?<![0-9A-Fa-f:\.])(?<sa>[0-9A-Fa-f:\.]+?)\.(?<sp>\d{1,5}) > (?<da>[0-9A-Fa-f:\.]+?)\.(?<dp>\d{1,5}): Flags \[(?<fl>[^\]]*)\](?:, seq (?<seq>\d+))?'
$Ipv4Regex   = [regex]'\d{1,3}(?:\.\d{1,3}){3}'

$Housekeep = [pscustomobject]@{ Last = Get-Date; LocalRefresh = [datetime]::MinValue }

# ============================================================
#  공통 함수
# ============================================================
function Get-StdState([string]$s) {
    if ($StdState.ContainsKey($s)) { return $StdState[$s] }
    return $s.ToUpper()
}

function Format-EP([string]$addr, [int]$port) {
    if ($addr -like '*:*') { return ('[{0}]:{1}' -f $addr, $port) }
    return ('{0}:{1}' -f $addr, $port)
}

function Test-Loopback([string]$addr) {
    return ($addr -like '127.*' -or $addr -eq '::1' -or $addr -like '::ffff:127.*')
}

function ConvertTo-CsvField($v) {
    $s = [string]$v
    # CSV 수식 주입 방지: Excel 이 수식으로 해석하는 문자(= + - @ 탭 CR)로 시작하면 ' 를 붙여 텍스트로 처리
    if ($s -match '^[=+\-@\t\r]') { $s = "'" + $s }
    if ($s -match '[",\r\n]') { return '"' + $s.Replace('"', '""') + '"' }
    return $s
}

function Get-ProcName([int]$procId) {
    # TIME_WAIT 등 종료 단계에서는 Windows 가 PID 를 0 으로 바꿈
    if ($procId -eq 0) { return $ExitedProcLabel }
    if ($procId -eq 4) { return 'System' }
    if ($ProcCache.ContainsKey($procId)) { return $ProcCache[$procId] }
    $name = 'unknown'
    try { $name = (Get-Process -Id $procId -ErrorAction Stop).ProcessName } catch { }
    $ProcCache[$procId] = $name
    return $name
}

function Get-Stat([string]$destKey) {
    if (-not $DestStats.ContainsKey($destKey)) { $DestStats[$destKey] = New-StatObject $destKey }
    return $DestStats[$destKey]
}

function Add-StatCount([string]$destKey, [string]$field, [int]$delta) {
    if (-not $field) { return }
    $s = Get-Stat $destKey
    $s.$field = $s.$field + $delta
    $Totals.$field = $Totals.$field + $delta
}

function Get-TcpSnapshot {
    if ($UseApi) {
        try { return [pscustomobject]@{ Ok = $true; Rows = [NetMon.TcpTable]::GetAll(); Error = '' } }
        catch { return [pscustomobject]@{ Ok = $false; Rows = $null; Error = $_.Exception.Message } }
    }
    try {
        $rows = @(Get-NetTCPConnection -ErrorAction Stop | ForEach-Object {
            [pscustomobject]@{
                Key           = '{0}|{1}|{2}|{3}' -f $_.LocalAddress, $_.LocalPort, $_.RemoteAddress, $_.RemotePort
                LocalAddress  = [string]$_.LocalAddress
                LocalPort     = [int]$_.LocalPort
                RemoteAddress = [string]$_.RemoteAddress
                RemotePort    = [int]$_.RemotePort
                State         = $_.State.ToString()
                OwningProcess = [int]$_.OwningProcess
            }
        })
        return [pscustomobject]@{ Ok = $true; Rows = $rows; Error = '' }
    } catch {
        # 연결이 정말 하나도 없는 경우만 정상(빈 목록)으로 취급
        if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { return [pscustomobject]@{ Ok = $true; Rows = @(); Error = '' } }
        return [pscustomobject]@{ Ok = $false; Rows = $null; Error = $_.Exception.Message }
    }
}

function Test-Include($c, [string]$proc, [bool]$inbound) {
    $ra = [string]$c.RemoteAddress
    if ($ra -eq '0.0.0.0' -or $ra -eq '::') { return $false }

    if (-not $IncludeLoopback -and (Test-Loopback $ra)) { return $false }

    if ($RemoteAddress) {
        $ok = $false
        foreach ($p in $RemoteAddress) { if ($ra -like $p) { $ok = $true; break } }
        if (-not $ok) { return $false }
    }

    if ($PortFilter) {
        # 송신: 상대 포트, 수신: 내 서비스 포트 기준
        $svcPort = [int]$c.RemotePort
        if ($inbound) { $svcPort = [int]$c.LocalPort }
        if ($PortFilter -notcontains $svcPort) { return $false }
    }

    if ($ProcessName) {
        $ok = $false
        foreach ($p in $ProcessName) {
            $pat = $p -replace '\.exe$', ''
            if ($proc -like $pat) { $ok = $true; break }
        }
        if (-not $ok) { return $false }
    }
    return $true
}

function Write-NetEvent {
    param($Entry, [string]$Kind, [string]$State, [string]$Note = '')

    $now = Get-Date
    $ref = $now
    if ($Entry.EndTime) { $ref = $Entry.EndTime }
    $elapsed = [int][Math]::Max(0, [Math]::Round(($ref - $Entry.FirstSeen).TotalMilliseconds))
    $k = $Kinds[$Kind]

    $fields = @(
        $now.ToString('yyyy-MM-dd HH:mm:ss.fff'), $State, $k.Label, $Entry.Direction, $Entry.Protocol,
        $Entry.Proc, $Entry.ProcId,
        $Entry.SrcAddr, $Entry.SrcPort, $Entry.DstAddr, $Entry.DstPort,
        $Entry.AttemptNo, $Entry.SynRetries, $elapsed, $Note
    )
    $Writer.WriteLine((($fields | ForEach-Object { ConvertTo-CsvField $_ }) -join ','))

    if ($Brief -and ($BriefHidden -contains $Kind)) { return }

    $line = '{0} {1,-12} {2,-22} {3,-22} -> {4,-22} #{5,-3} {6,7}ms  [{7}] {8}' -f `
        $now.ToString('HH:mm:ss.fff'), $State,
        ('{0}({1})' -f $Entry.Proc, $Entry.ProcId),
        (Format-EP $Entry.SrcAddr $Entry.SrcPort),
        (Format-EP $Entry.DstAddr $Entry.DstPort),
        $Entry.AttemptNo, $elapsed, $k.Label, $Note
    Write-Host $line -ForegroundColor $k.Color
}

function New-Entry {
    param([string]$Key, [bool]$Inbound, [string]$Protocol, [string]$Proc, [int]$ProcId,
          [string]$LocalAddr, [int]$LocalPort, [string]$RemoteAddr, [int]$RemotePort,
          [string]$State, [bool]$Existing, [datetime]$FirstSeen)

    if ($Inbound) {
        $dir = 'IN'
        $src = $RemoteAddr; $srcPort = $RemotePort; $dst = $LocalAddr;  $dstPort = $LocalPort
    } else {
        $dir = 'OUT'
        $src = $LocalAddr;  $srcPort = $LocalPort;  $dst = $RemoteAddr; $dstPort = $RemotePort
    }
    $destKey = Format-EP $dst $dstPort
    if ($Protocol -ne 'TCP') { $destKey = '{0} ({1})' -f $destKey, $Protocol }
    if ($Inbound) { $destKey = 'IN ' + $destKey }

    return [pscustomobject]@{
        Key            = $Key
        Direction      = $dir
        Protocol       = $Protocol
        Proc           = $Proc
        ProcId         = $ProcId
        SrcAddr        = $src
        SrcPort        = $srcPort
        DstAddr        = $dst
        DstPort        = $dstPort
        DestKey        = $destKey
        AttemptNo      = 0
        FirstSeen      = $FirstSeen
        EndTime        = $null
        State          = $State
        WasEstablished = $false
        SynRetries     = 0
        IsExisting     = $Existing
        IsLoopback     = (Test-Loopback $RemoteAddr)
        Blocked        = $false
        BlockFilter    = ''
        RstNotified    = $false
        CloseReason    = ''
    }
}

function Register-Attempt($e, [string]$proc, [int]$procId) {
    Add-StatCount $e.DestKey 'Attempts' 1
    $stat = Get-Stat $e.DestKey
    if ($procId -ne 0) { [void]$stat.Processes.Add($proc) }
    $e.AttemptNo = $stat.Attempts
}

function Add-NewConnection($c, [string]$st, [string]$key, $listenPorts, [bool]$existing) {
    $inbound = ($st -eq 'SynReceived') -or $listenPorts.Contains([int]$c.LocalPort)
    if ($inbound -and -not $IncludeInbound) { [void]$Ignored.Add($key); return }

    $procId = [int]$c.OwningProcess
    $proc   = Get-ProcName $procId
    if (-not (Test-Include $c $proc $inbound)) { [void]$Ignored.Add($key); return }

    $e = New-Entry -Key $key -Inbound $inbound -Protocol 'TCP' -Proc $proc -ProcId $procId `
                   -LocalAddr ([string]$c.LocalAddress) -LocalPort ([int]$c.LocalPort) `
                   -RemoteAddr ([string]$c.RemoteAddress) -RemotePort ([int]$c.RemotePort) `
                   -State $st -Existing $existing -FirstSeen (Get-Date)
    $Tracked[$key] = $e
    $std = Get-StdState $st

    # 기존 연결은 통계에 포함하지 않음 (시도/성공/종료 수치 일관성 유지)
    if ($existing) {
        if ($st -ne 'SynSent' -and $st -ne 'SynReceived') { $e.WasEstablished = $true }
        Write-NetEvent $e 'EXISTING' $std '모니터링 시작 시점에 이미 존재하던 연결 (통계 제외)'
        return
    }

    Register-Attempt $e $proc $procId

    # pktmon: 같은 4-tuple 의 오래된 패킷 집계는 이전 연결 것이므로 초기화
    if ($PktInfo.ContainsKey($key) -and ((Get-Date) - $PktInfo[$key].First).TotalSeconds -gt 30) { $PktInfo.Remove($key) }
    if ($PktInfo.ContainsKey($key)) { $e.SynRetries = [Math]::Max(0, $PktInfo[$key].SynTx - 1) }

    switch ($st) {
        'SynSent' {
            Write-NetEvent $e 'ATTEMPT' $std ('{0} 으로 {1}번째 연결 시도' -f $e.DestKey, $e.AttemptNo)
        }
        'SynReceived' {
            Write-NetEvent $e 'ATTEMPT' $std ('외부({0})로부터 연결 요청 수신, {1}번째' -f (Format-EP $e.SrcAddr $e.SrcPort), $e.AttemptNo)
        }
        'Established' {
            $e.WasEstablished = $true; Add-StatCount $e.DestKey 'Connected' 1
            Write-NetEvent $e 'CONNECTED' $std ('{0}번째 시도 즉시 연결됨 (SYN_SENT 단계는 조회 주기보다 빨라 미포착)' -f $e.AttemptNo)
        }
        default {
            $e.WasEstablished = $true; Add-StatCount $e.DestKey 'Connected' 1
            Write-NetEvent $e 'CONNECTED' $std '짧은 연결 - 이미 종료 단계에서 감지됨'
        }
    }
}

function Test-Reused($e, [string]$st, [int]$procId) {
    # 동일 4-tuple 이 조회 주기 사이에 재사용된 경우 -> 새 연결로 취급
    if ($st -eq 'SynSent' -and $e.State -ne 'SynSent') { return $true }
    if ($procId -ne 0 -and $e.ProcId -ne 0 -and $procId -ne $e.ProcId) { return $true }
    return $false
}

function Update-Connection($e, [string]$st) {
    if ($e.State -eq $st) { return }
    $old = Get-StdState $e.State
    $new = Get-StdState $st
    $e.State = $st

    if ($st -eq 'Established' -and -not $e.WasEstablished) {
        $e.WasEstablished = $true
        if (-not $e.IsExisting) { Add-StatCount $e.DestKey 'Connected' 1 }
        Write-NetEvent $e 'CONNECTED' $new ('{0} -> {1}' -f $old, $new)
    } else {
        Write-NetEvent $e 'STATE' $new ('{0} -> {1}' -f $old, $new)
    }
}

# ------------------------------------------------------------
#  실패 판정
# ------------------------------------------------------------
function Get-FailVerdict($e) {
    $end = $e.EndTime
    if (-not $end) { $end = Get-Date }
    $sec = ($end - $e.FirstSeen).TotalSeconds

    if ($e.Blocked) {
        return [pscustomobject]@{ Kind = 'BLOCKED'; State = 'BLOCKED'; Confirmed = $true
            Note = ('{0:N1}초, Windows 방화벽(WFP)이 연결 차단 (보안로그 5157, 필터ID {1})' -f $sec, $e.BlockFilter) }
    }

    $pktNote = ''
    if ($Pktmon -and -not $e.IsLoopback) {
        if ($PktInfo.ContainsKey($e.Key)) {
            $pk = $PktInfo[$e.Key]
            if ($pk.RstRx -gt 0) {
                return [pscustomobject]@{ Kind = 'REFUSED'; State = 'REFUSED'; Confirmed = $true
                    Note = ('{0:N1}초, SYN {1}회 전송 / RST {2}회 수신 - 상대가 연결 거부 (포트 닫힘/서비스 없음)' -f $sec, $pk.SynTx, $pk.RstRx) }
            }
            if ($pk.Unreach) {
                return [pscustomobject]@{ Kind = 'UNREACH'; State = 'UNREACHABLE'; Confirmed = $true
                    Note = ('{0:N1}초, ICMP 도달불가 수신 - {1}' -f $sec, $pk.Unreach) }
            }
            if ($pk.SynTx -gt 0 -and $pk.SynAckRx -eq 0) {
                if ($sec -ge $TimeoutThresholdSec) {
                    return [pscustomobject]@{ Kind = 'TIMEOUT'; State = 'TIMEOUT'; Confirmed = $true
                        Note = ('{0:N1}초, SYN {1}회 전송했으나 응답 없음 (pktmon 확인) - 경로상 차단/호스트 없음' -f $sec, $pk.SynTx) }
                }
                return [pscustomobject]@{ Kind = 'CANCELED'; State = 'CANCELED'; Confirmed = $true
                    Note = ('{0:N1}초, SYN {1}회 전송 후 응답을 받기 전에 프로그램이 시도를 취소' -f $sec, $pk.SynTx) }
            }
        }
        $pktNote = ' / 패킷 미확인'
    }

    if ($sec -ge $TimeoutThresholdSec) {
        return [pscustomobject]@{ Kind = 'TIMEOUT'; State = 'TIMEOUT'; Confirmed = $false
            Note = ('{0:N1}초 동안 응답 없음 (SYN 재전송 {1}회) - 방화벽 차단/호스트 없음 추정{2}' -f $sec, $e.SynRetries, $pktNote) }
    }
    return [pscustomobject]@{ Kind = 'REFUSED'; State = 'REFUSED'; Confirmed = $false
        Note = ('{0:N1}초 내 실패 - 상대 포트 닫힘(RST)/도달불가/앱 취소 추정{1}' -f $sec, $pktNote) }
}

function Complete-Failure($e) {
    $v = Get-FailVerdict $e
    if (-not $e.IsExisting) { Add-StatCount $e.DestKey $Kinds[$v.Kind].Stat 1 }
    $note = $v.Note
    if ($e.CloseReason) { $note += ' / ' + $e.CloseReason }
    Write-NetEvent $e $v.Kind $v.State $note
    $FailedRecords[$e.Key] = [pscustomobject]@{ Entry = $e; Kind = $v.Kind; Confirmed = $v.Confirmed; Time = Get-Date }
}

function Update-FailRecord($rec, $v) {
    # 사후에 도착한 방화벽 이벤트/패킷 정보로 판정 정정
    if ($rec.Kind -eq $v.Kind) { $rec.Confirmed = $v.Confirmed; return }
    $e = $rec.Entry
    if (-not $e.IsExisting) {
        Add-StatCount $e.DestKey $Kinds[$rec.Kind].Stat -1
        Add-StatCount $e.DestKey $Kinds[$v.Kind].Stat 1
    }
    Write-NetEvent $e 'RECLASS' $v.State ('판정 정정: {0} -> {1} / {2}' -f $Kinds[$rec.Kind].Label, $Kinds[$v.Kind].Label, $v.Note)
    $rec.Kind = $v.Kind
    $rec.Confirmed = $v.Confirmed
}

function Close-Connection($e, [string]$Reason = '') {
    $e.EndTime = Get-Date
    $e.CloseReason = $Reason
    if ($e.WasEstablished) {
        if (-not $e.IsExisting) { Add-StatCount $e.DestKey 'Closed' 1 }
        $note = '연결 해제 (마지막 상태: {0})' -f (Get-StdState $e.State)
        if ($e.State -eq 'Established') { $note = '연결 해제 (ESTABLISHED 에서 바로 소멸 - RST/강제종료 추정)' }
        if ($Reason) { $note += ' / ' + $Reason }
        Write-NetEvent $e 'CLOSED' 'CLOSED' $note
        return
    }
    if ($GraceMs -gt 0) { $Pending.Add($e); return }
    Complete-Failure $e
}

function Invoke-PendingFailures([bool]$Force) {
    if ($Pending.Count -eq 0) { return }
    $now = Get-Date
    $due  = New-Object 'System.Collections.Generic.List[object]'
    $keep = New-Object 'System.Collections.Generic.List[object]'
    foreach ($e in $Pending) {
        if ($Force -or ($now - $e.EndTime).TotalMilliseconds -ge $GraceMs) { $due.Add($e) } else { $keep.Add($e) }
    }
    $Pending.Clear()
    foreach ($e in $keep) { $Pending.Add($e) }
    foreach ($e in $due)  { Complete-Failure $e }
}

function Find-Entry([string]$key) {
    if ($Tracked.ContainsKey($key)) { return $Tracked[$key] }
    foreach ($e in $Pending) { if ($e.Key -eq $key) { return $e } }
    return $null
}

# ============================================================
#  방화벽 감사 (-FirewallAudit)
# ============================================================
function Get-AuditSetting {
    # 반환: 0=없음, 1=성공, 2=실패, 3=성공+실패 (auditpol /backup 의 Setting Value - 언어 무관)
    $ErrorActionPreference = 'Continue'
    $tmp = Join-Path $env:TEMP ('netmon_audit_{0}.csv' -f [guid]::NewGuid().ToString('N'))
    try {
        $out = & auditpol.exe /backup "/file:$tmp" 2>&1
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $tmp)) { throw ('auditpol /backup 실패: {0}' -f ($out | Out-String).Trim()) }
        $line = Get-Content -LiteralPath $tmp | Where-Object { $_ -match [regex]::Escape($FwAuditGuid) } | Select-Object -First 1
        if (-not $line) { return 0 }
        $n = 0
        if ([int]::TryParse((($line -split ',')[-1]).Trim(), [ref]$n)) { return $n }
        return 0
    } finally {
        Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
    }
}

function Set-AuditFailure([bool]$Enable) {
    $ErrorActionPreference = 'Continue'
    $flag = 'disable'
    if ($Enable) { $flag = 'enable' }
    $out = & auditpol.exe /set "/subcategory:$FwAuditGuid" "/failure:$flag" 2>&1
    if ($LASTEXITCODE -ne 0) { throw ('auditpol /set 실패: {0}' -f ($out | Out-String).Trim()) }
}

function Get-LatestSecurityRecordId {
    $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('Security', [System.Diagnostics.Eventing.Reader.PathType]::LogName, '*')
    $q.ReverseDirection = $true
    $r = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
    try {
        $ev = $r.ReadEvent()
        if ($ev) { try { return [long]$ev.RecordId } finally { $ev.Dispose() } }
        return [long]0
    } finally { $r.Dispose() }
}

function Save-Recovery {
    $state = [pscustomobject]@{
        Time          = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Pid           = $PID
        AuditOriginal = $(if ($Fw.Changed) { $Fw.Original } else { -1 })
        PktmonStarted = $Pkt.Started
    }
    $state | ConvertTo-Json | Out-File -FilePath $RecoveryPath -Encoding utf8
}

function Invoke-Recovery {
    # 이전 실행이 창 닫기 등으로 비정상 종료되어 정리하지 못한 설정 복원
    if (-not (Test-Path -LiteralPath $RecoveryPath)) { return }

    # 복구 파일의 주인(진단 실행)이 아직 살아 있으면 정상 상태이므로 건드리지 않음
    # (내가 진단 뮤텍스를 보유했다면 다른 진단 실행은 없으므로 남은 파일은 비정상 종료 흔적)
    if (-not $DiagMutexOwned -and (Test-DiagRunning)) { return }

    if (-not $IsAdmin) {
        Write-Host '[주의] 이전 실행이 비정상 종료되어 감사 정책/pktmon 정리가 필요합니다. 관리자 권한으로 한 번 실행하면 자동 복구됩니다.' -ForegroundColor Yellow
        return
    }
    $ErrorActionPreference = 'Continue'
    try {
        $r = Get-Content -LiteralPath $RecoveryPath -Raw | ConvertFrom-Json
        if ($r.AuditOriginal -ge 0 -and ([int]$r.AuditOriginal -band 2) -eq 0) { Set-AuditFailure $false }
        if ($r.PktmonStarted) {
            $null = & pktmon.exe stop 2>&1
            $null = & pktmon.exe filter remove 2>&1
        }
        Remove-Item -LiteralPath $RecoveryPath -Force
        Write-Host ('[복구] 이전 비정상 종료({0})의 감사 정책/pktmon 설정을 정리했습니다.' -f $r.Time) -ForegroundColor Yellow
    } catch {
        Write-Host ('[복구 실패] {0}  ->  {1} 확인 필요' -f $_.Exception.Message, $RecoveryPath) -ForegroundColor Red
    }
}

function Start-FirewallAudit {
    $Fw.Original = Get-AuditSetting
    if (($Fw.Original -band 2) -eq 0) {
        $Fw.Changed = $true
        Save-Recovery
        Set-AuditFailure $true
    }
    if (((Get-AuditSetting) -band 2) -eq 0) {
        $Fw.PolicyWarning = '감사 정책이 적용되지 않았습니다 (그룹 정책 또는 "감사: 감사 정책 하위 범주 설정을 강제로 사용" 설정 확인)'
    }
    $Fw.LastId = Get-LatestSecurityRecordId
    $Fw.Enabled = $true
    $Fw.RateCheckTime = Get-Date
    $Fw.StartTime = $Fw.RateCheckTime

    # 보안 로그 용량/보존 방식 확인 (감사 이벤트가 다른 보안 기록을 밀어낼 수 있음)
    try {
        $cfg = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration('Security')
        $Fw.LogMaxMB = [Math]::Round($cfg.MaximumSizeInBytes / 1MB, 1)
        $Fw.LogMode = switch ($cfg.LogMode.ToString()) {
            'Circular'   { '가득 차면 오래된 기록부터 덮어씀' }
            'AutoBackup' { '가득 차면 보관 파일로 백업 후 새로 기록' }
            'Retain'     { '가득 차면 더 이상 기록하지 않음' }
            default      { $cfg.LogMode.ToString() }
        }
        $cfg.Dispose()
    } catch {
        $Fw.LogMode = '확인 불가'
    }
}

function Test-FirewallEventRate {
    # 1분마다 5157 발생량 확인, 기준 초과 시 1회 경고
    $now = Get-Date
    $span = ($now - $Fw.RateCheckTime).TotalSeconds
    if ($span -lt 60) { return }
    $perMin = ($Fw.Events - $Fw.RateCheckEvents) / $span * 60
    $Fw.RateCheckTime = $now
    $Fw.RateCheckEvents = $Fw.Events
    if ($perMin -gt $Fw.PeakPerMin) { $Fw.PeakPerMin = $perMin }
    if ($perMin -ge $FwRateWarnPerMin -and -not $Fw.RateWarned) {
        $Fw.RateWarned = $true
        Write-Host ('[주의] 방화벽 차단 이벤트가 분당 약 {0:N0}건 보안 로그에 기록되고 있습니다 (보안 로그 최대 {1}MB, {2}). 장시간 실행 시 다른 보안 기록이 덮어써질 수 있습니다.' -f $perMin, $Fw.LogMaxMB, $Fw.LogMode) -ForegroundColor Yellow
    }
}

function Stop-FirewallAudit {
    if ($Fw.Changed) { Set-AuditFailure $false; $Fw.Changed = $false }
}

function Read-FirewallEvents {
    $xpath = '*[System[(EventID=5157) and (EventRecordID > {0})]]' -f $Fw.LastId
    $r = $null
    try {
        $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('Security', [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
        $r = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q)
        for ($i = 0; $i -lt 5000; $i++) {
            $ev = $r.ReadEvent()
            if ($null -eq $ev) { break }
            try {
                if ($ev.RecordId -gt $Fw.LastId) { $Fw.LastId = [long]$ev.RecordId }
                $p = $ev.Properties
                if ($p.Count -ge 9) {
                    $Fw.Events++
                    Invoke-FirewallBlock -ProcId ([int]$p[0].Value) -App ([string]$p[1].Value) -DirRaw ([string]$p[2].Value) `
                        -LocalAddr ([string]$p[3].Value) -LocalPort ([int]$p[4].Value) `
                        -RemoteAddr ([string]$p[5].Value) -RemotePort ([int]$p[6].Value) `
                        -Proto ([int]$p[7].Value) -FilterId ([string]$p[8].Value) -Time $ev.TimeCreated
                }
            } finally { $ev.Dispose() }
        }
    } catch {
        $Fw.Errors++
        if ($_.Exception.Message -ne $Fw.LastError) {
            Write-Host ('[방화벽 이벤트 조회 오류] {0}' -f $_.Exception.Message) -ForegroundColor DarkRed
        }
        $Fw.LastError = $_.Exception.Message
    } finally {
        if ($r) { $r.Dispose() }
    }
}

function Invoke-FirewallBlock {
    # 5157 이벤트: Source = 로컬, Destination = 원격 (방향과 무관), Direction %%14592=수신 %%14593=송신
    param([int]$ProcId, [string]$App, [string]$DirRaw, [string]$LocalAddr, [int]$LocalPort,
          [string]$RemoteAddr, [int]$RemotePort, [int]$Proto, [string]$FilterId, $Time)

    $inbound = ($DirRaw -match '14592')
    if ($inbound -and -not $IncludeInbound) { return }

    $protoName = switch ($Proto) { 6 { 'TCP' } 17 { 'UDP' } 1 { 'ICMP' } 58 { 'ICMPv6' } default { "P$Proto" } }
    $proc = ''
    if ($App) { $proc = [IO.Path]::GetFileNameWithoutExtension($App) }
    if (-not $proc) { $proc = Get-ProcName $ProcId }

    $c = [pscustomobject]@{ LocalAddress = $LocalAddr; LocalPort = $LocalPort; RemoteAddress = $RemoteAddr; RemotePort = $RemotePort }
    if (-not (Test-Include $c $proc $inbound)) { return }

    $key = '{0}|{1}|{2}|{3}' -f $LocalAddr, $LocalPort, $RemoteAddr, $RemotePort
    $now = Get-Date

    # 같은 차단이 여러 계층에서 중복 기록되는 경우 제거
    $sig = '{0}|{1}' -f $key, $protoName
    if ($RecentBlocks.ContainsKey($sig) -and ($now - $RecentBlocks[$sig]).TotalSeconds -lt 5) { return }
    $RecentBlocks[$sig] = $now

    if ($protoName -eq 'TCP') {
        # 1) 아직 추적 중이거나 판정 보류 중인 연결 -> 최종 판정 시 BLOCKED
        $e = Find-Entry $key
        if ($e -and -not $e.WasEstablished) {
            $e.Blocked = $true
            $e.BlockFilter = $FilterId
            return
        }
        # 2) 이미 다른 사유로 판정된 연결 -> 정정
        if ($FailedRecords.ContainsKey($key)) {
            $rec = $FailedRecords[$key]
            $rec.Entry.Blocked = $true
            $rec.Entry.BlockFilter = $FilterId
            Update-FailRecord $rec (Get-FailVerdict $rec.Entry)
            return
        }
    }

    # 3) 연결 테이블에 나타나기도 전에 차단된 시도 (WFP 차단은 즉시 실패하므로 대부분 여기에 해당)
    $t = $now
    if ($Time) { $t = [datetime]$Time }
    $e = New-Entry -Key $key -Inbound $inbound -Protocol $protoName -Proc $proc -ProcId $ProcId `
                   -LocalAddr $LocalAddr -LocalPort $LocalPort -RemoteAddr $RemoteAddr -RemotePort $RemotePort `
                   -State 'Blocked' -Existing $false -FirstSeen $t
    $e.EndTime = $t
    $e.Blocked = $true
    $e.BlockFilter = $FilterId
    Register-Attempt $e $proc $ProcId
    Add-StatCount $e.DestKey 'Blocked' 1
    Write-NetEvent $e 'BLOCKED' 'BLOCKED' ('[{0}] Windows 방화벽(WFP)이 연결 차단 - 보안로그 5157, 필터ID {1}, 이벤트시각 {2}' -f $protoName, $FilterId, $t.ToString('HH:mm:ss.fff'))
    $FailedRecords[$key] = [pscustomobject]@{ Entry = $e; Kind = 'BLOCKED'; Confirmed = $true; Time = $now }
}

# ============================================================
#  pktmon (-Pktmon)
# ============================================================
function Update-LocalAddrs {
    $LocalAddrs.Clear()
    foreach ($ni in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        try {
            foreach ($ua in $ni.GetIPProperties().UnicastAddresses) {
                [void]$LocalAddrs.Add(($ua.Address.ToString() -replace '%.*$', ''))
            }
        } catch { }
    }
}

function Get-PktInfo([string]$key) {
    $now = Get-Date
    if (-not $PktInfo.ContainsKey($key)) {
        $PktInfo[$key] = [pscustomobject]@{ SynTx = 0; SynAckRx = 0; RstRx = 0; Unreach = ''; First = $now; Last = $now }
    }
    $pk = $PktInfo[$key]
    $pk.Last = $now
    return $pk
}

function Invoke-PktLine([string]$line) {
    if ($line.Length -lt 12) { return }

    $m = $PktTcpRegex.Match($line)
    if ($m.Success) {
        $sa = $m.Groups['sa'].Value; $sp = [int]$m.Groups['sp'].Value
        $da = $m.Groups['da'].Value; $dp = [int]$m.Groups['dp'].Value
        $fl = $m.Groups['fl'].Value; $sq = $m.Groups['seq'].Value
        $now = Get-Date

        # 동일 패킷이 여러 지점에서 기록되는 경우 제거 (재전송은 0.5초 이상 간격)
        $sig = '{0}|{1}|{2}|{3}|{4}|{5}' -f $sa, $sp, $da, $dp, $fl, $sq
        if ($PktSeen.ContainsKey($sig) -and ($now - $PktSeen[$sig]).TotalMilliseconds -lt 300) { return }
        $PktSeen[$sig] = $now
        $Pkt.Packets++

        $tx = $LocalAddrs.Contains($sa)
        if ($tx) { $key = '{0}|{1}|{2}|{3}' -f $sa, $sp, $da, $dp }
        else     { $key = '{0}|{1}|{2}|{3}' -f $da, $dp, $sa, $sp }

        $isSyn = $fl.Contains('S'); $isAck = $fl.Contains('.'); $isRst = $fl.Contains('R')
        if (-not ($isSyn -or $isRst)) { return }

        $pk = Get-PktInfo $key
        $e  = Find-Entry $key

        if ($isRst -and -not $tx) {
            $pk.RstRx++
            if ($e -and -not $e.WasEstablished -and -not $e.RstNotified) {
                $e.RstNotified = $true
                Write-NetEvent $e 'PKT' 'RST_RECEIVED' '상대가 RST 로 응답 - 연결 거부 (pktmon)'
            }
        }
        elseif ($isSyn -and -not $isAck -and $tx) {
            $pk.SynTx++
            if ($e -and -not $e.WasEstablished -and $pk.SynTx -ge 2) {
                $e.SynRetries = $pk.SynTx - 1
                Write-NetEvent $e 'RETRY' 'SYN_SENT' ('SYN 재전송 {0}회째 (pktmon 실측)' -f $e.SynRetries)
            }
        }
        elseif ($isSyn -and $isAck -and -not $tx) {
            $pk.SynAckRx++
        }
        return
    }

    if ($line -match '(?i)unreachable') {
        $ips = @($Ipv4Regex.Matches($line) | ForEach-Object { $_.Value })
        if ($ips.Count -eq 0) { return }
        if ($LocalAddrs.Contains($ips[0])) { return }   # 이 단말이 보낸 ICMP 는 제외

        $snippet = ([regex]::Match($line, '(?i)ICMP6?[^\r\n]{0,100}?unreachable')).Value
        if (-not $snippet) { $snippet = 'ICMP unreachable' }
        $port = 0
        $pm = [regex]::Match($line, '(?i)(?:tcp )?port (\d{1,5}) unreachable')
        if ($pm.Success) { $port = [int]$pm.Groups[1].Value }

        $cands = New-Object 'System.Collections.Generic.List[object]'
        foreach ($x in $Tracked.Values) { $cands.Add($x) }
        foreach ($x in $Pending)        { $cands.Add($x) }
        foreach ($e in $cands) {
            if ($e.WasEstablished -or $e.Direction -ne 'OUT') { continue }
            if ($ips -notcontains $e.DstAddr) { continue }
            if ($port -ne 0 -and $port -ne $e.DstPort) { continue }
            $pk = Get-PktInfo $e.Key
            if (-not $pk.Unreach) {
                $pk.Unreach = $snippet.Trim()
                Write-NetEvent $e 'PKT' 'ICMP_UNREACH' ('ICMP 도달불가 수신: {0} (pktmon)' -f $pk.Unreach)
            }
        }
    }
}

function Read-PktmonOutput {
    if (-not $Pkt.Stream) { return }
    try {
        $len = $Pkt.Stream.Length
        if ($len -le $Pkt.Pos) { return }
        $count = [int][Math]::Min($len - $Pkt.Pos, 4MB)

        if (-not $Pkt.EncodingChecked) {
            if ($count -lt 4) { return }
            $probe = New-Object byte[] ([Math]::Min($count, 512))
            $Pkt.Stream.Position = $Pkt.Pos
            [void]$Pkt.Stream.Read($probe, 0, $probe.Length)
            $zeros = @($probe | Where-Object { $_ -eq 0 }).Count
            if ($zeros -gt ($probe.Length / 4)) { $Pkt.Encoding = [Text.Encoding]::Unicode }
            else { $Pkt.Encoding = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage) }
            $Pkt.EncodingChecked = $true
        }
        if ($Pkt.Encoding -is [Text.UnicodeEncoding]) { $count -= ($count % 2) }
        if ($count -le 0) { return }

        $buf = New-Object byte[] $count
        $Pkt.Stream.Position = $Pkt.Pos
        $n = $Pkt.Stream.Read($buf, 0, $count)
        $Pkt.Pos += $n

        $text  = $Pkt.Partial + $Pkt.Encoding.GetString($buf, 0, $n)
        $lines = $text -split "`r?`n"
        $Pkt.Partial = $lines[-1]
        for ($i = 0; $i -lt $lines.Length - 1; $i++) {
            $Pkt.Lines++
            Invoke-PktLine $lines[$i]
        }
    } catch {
        Write-Host ('[pktmon 출력 읽기 오류] {0}' -f $_.Exception.Message) -ForegroundColor DarkRed
    }
}

function Start-PktmonCapture {
    $ErrorActionPreference = 'Continue'
    $exe = Get-Command pktmon.exe -ErrorAction SilentlyContinue
    if (-not $exe) { throw 'pktmon.exe 를 찾을 수 없습니다 (Windows 10 1809 이상 필요).' }

    Update-LocalAddrs

    # 주의: pktmon 필터는 시스템 전역 설정이므로 기존 필터를 제거하고 이 도구 전용 필터를 등록
    $null = & $exe.Source filter remove 2>&1
    $filters = @(
        @('NetMon_SYN',    '-t', 'TCP', 'SYN'),
        @('NetMon_RST',    '-t', 'TCP', 'RST'),
        @('NetMon_ICMP',   '-t', 'ICMP'),
        @('NetMon_ICMPv6', '-t', 'ICMPv6')
    )
    foreach ($f in $filters) {
        $out = & $exe.Source filter add @f 2>&1
        if ($LASTEXITCODE -ne 0) { throw ('pktmon filter add 실패 ({0}): {1}' -f ($f -join ' '), ($out | Out-String).Trim()) }
    }

    $Pkt.Started = $true
    Save-Recovery

    $Pkt.Proc = Start-Process -FilePath $exe.Source `
        -ArgumentList 'start', '--capture', '--comp', 'nics', '--pkt-size', '128', '--log-mode', 'real-time' `
        -RedirectStandardOutput $PktRawPath -RedirectStandardError $PktErrPath -WindowStyle Hidden -PassThru

    Start-Sleep -Milliseconds 1500
    if ($Pkt.Proc.HasExited) {
        $msg = ((Get-Content -LiteralPath $PktRawPath, $PktErrPath -ErrorAction SilentlyContinue) -join ' ').Trim()
        throw ("pktmon 시작 실패 (종료코드 {0}): {1}`r`n  다른 pktmon 캡처가 실행 중이면 관리자 PowerShell 에서 'pktmon stop' 후 다시 실행하세요." -f $Pkt.Proc.ExitCode, $msg)
    }
    $Pkt.Stream = New-Object System.IO.FileStream($PktRawPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
}

function Stop-PktmonCapture {
    $ErrorActionPreference = 'Continue'
    $null = & pktmon.exe stop 2>&1
    if ($Pkt.Proc) {
        try { if (-not $Pkt.Proc.WaitForExit(5000)) { $Pkt.Proc.Kill() } } catch { }
    }
    Read-PktmonOutput           # 종료 시 남은 출력 마저 처리
    if ($Pkt.Partial) { Invoke-PktLine $Pkt.Partial; $Pkt.Partial = '' }
    $null = & pktmon.exe filter remove 2>&1
    if ($Pkt.Stream) { $Pkt.Stream.Dispose(); $Pkt.Stream = $null }
    $Pkt.Started = $false
    if ((Test-Path -LiteralPath $PktErrPath) -and (Get-Item -LiteralPath $PktErrPath).Length -eq 0) {
        Remove-Item -LiteralPath $PktErrPath -ErrorAction SilentlyContinue
    }
}

function Invoke-FinalReconcile {
    # 종료 시점에 늦게 도착한 패킷 정보로, 추정 판정이었던 실패 건을 다시 판정
    foreach ($rec in @($FailedRecords.Values)) {
        if ($rec.Confirmed) { continue }
        $v = Get-FailVerdict $rec.Entry
        if ($v.Confirmed) { Update-FailRecord $rec $v }
    }
}

# ============================================================
#  기타
# ============================================================
function Invoke-Housekeeping {
    $now = Get-Date
    if (($now - $Housekeep.Last).TotalSeconds -lt 10) { return }
    $Housekeep.Last = $now

    foreach ($k in @($PktSeen.Keys))      { if (($now - $PktSeen[$k]).TotalSeconds -gt 5)       { $PktSeen.Remove($k) } }
    foreach ($k in @($RecentBlocks.Keys)) { if (($now - $RecentBlocks[$k]).TotalSeconds -gt 10)  { $RecentBlocks.Remove($k) } }
    foreach ($k in @($PktInfo.Keys)) {
        if (-not $Tracked.ContainsKey($k) -and ($now - $PktInfo[$k].Last).TotalSeconds -gt 300) { $PktInfo.Remove($k) }
    }
    foreach ($k in @($FailedRecords.Keys)) {
        $rec = $FailedRecords[$k]
        $keepForReconcile = $Pktmon -and -not $rec.Confirmed
        if (-not $keepForReconcile -and ($now - $rec.Time).TotalSeconds -gt 120) { $FailedRecords.Remove($k) }
    }
    if ($Fw.Enabled) { Test-FirewallEventRate }
    if ($Pktmon -and ($now - $Housekeep.LocalRefresh).TotalSeconds -ge 30) {
        $Housekeep.LocalRefresh = $now
        Update-LocalAddrs
    }
}

function Test-QuitKey {
    try {
        while ([Console]::KeyAvailable) {
            $k = [Console]::ReadKey($true)
            if ($k.Key -eq [ConsoleKey]::Q) { return $true }
        }
    } catch { }
    return $false
}

function Update-Title {
    try {
        $avg = 0
        if ($Scan.Count -gt 0) { $avg = $Scan.TotalMs / $Scan.Count }
        $Host.UI.RawUI.WindowTitle = 'NetMonitor | 추적 {0} | 시도 {1} 성공 {2} 타임아웃 {3} 거부 {4} 차단 {5} | 조회 {6:N1}ms' -f `
            $Tracked.Count, $Totals.Attempts, $Totals.Connected, $Totals.Timeout, $Totals.Refused, $Totals.Blocked, $avg
    } catch { }
}

function Write-Summary {
    $end = Get-Date
    $rows = $DestStats.Values | Sort-Object Attempts -Descending | ForEach-Object {
        $d = $_.Dest
        $active = @($Tracked.Values | Where-Object { $_.DestKey -eq $d -and -not $_.IsExisting }).Count
        [pscustomobject]@{
            '목적지'   = $d
            '프로세스' = (@($_.Processes) -join ',')
            '시도'     = $_.Attempts
            '성공'     = $_.Connected
            '타임아웃' = $_.Timeout
            '거부'     = $_.Refused
            '차단'     = $_.Blocked
            '도달불가' = $_.Unreach
            '취소'     = $_.Canceled
            '종료'     = $_.Closed
            '진행중'   = $active
        }
    }

    $avg = 0
    if ($Scan.Count -gt 0) { $avg = $Scan.TotalMs / $Scan.Count }
    $method = 'Windows API (GetExtendedTcpTable)'
    if (-not $UseApi) { $method = 'Get-NetTCPConnection (대체 모드)' }

    $text  = "===== 네트워크 연결 모니터링 요약 =====`r`n"
    $text += "기간      : {0} ~ {1} ({2:N0}초)`r`n" -f $StartTime.ToString('yyyy-MM-dd HH:mm:ss'), $end.ToString('yyyy-MM-dd HH:mm:ss'), ($end - $StartTime).TotalSeconds
    $text += "로그 파일 : {0}`r`n" -f $OutputPath
    $text += "조회 방식 : {0} / 조회 {1}회, 평균 {2:N1}ms, 최대 {3:N1}ms, 실패 {4}회`r`n" -f `
        $method, $Scan.Count, $avg, $Scan.MaxMs, $Scan.Failures
    if ($FirewallAudit) {
        $perHour = 0
        if ($Fw.StartTime) {
            $hrs = ($end - $Fw.StartTime).TotalHours
            if ($hrs -gt 0) { $perHour = $Fw.Events / $hrs }
        }
        $text += "방화벽감사: 보안로그 5157 이벤트 {0}건 (시간당 약 {1:N0}건, 최대 분당 {2:N0}건 - 필터 제외/수신 차단 포함), 조회 오류 {3}회`r`n" -f `
            $Fw.Events, $perHour, $Fw.PeakPerMin, $Fw.Errors
        $text += "            보안 로그 최대 {0}MB / {1}`r`n" -f $Fw.LogMaxMB, $Fw.LogMode
        if ($Fw.PolicyWarning) { $text += "            [주의] {0}`r`n" -f $Fw.PolicyWarning }
    }
    if ($Pktmon) {
        $text += "pktmon    : 출력 {0}줄, TCP SYN/RST 패킷 {1}건, 원본 {2}`r`n" -f $Pkt.Lines, $Pkt.Packets, $PktRawPath
        if ($Pkt.Lines -eq 0) { $text += "            [주의] pktmon 출력이 없습니다. 캡처 실패 또는 출력 버퍼링 여부를 원본 파일로 확인하세요.`r`n" }
    }
    $text += "전체      : 시도 {0} / 성공 {1} / 타임아웃 {2} / 거부 {3} / 차단 {4} / 도달불가 {5} / 취소 {6} / 종료 {7}`r`n" -f `
        $Totals.Attempts, $Totals.Connected, $Totals.Timeout, $Totals.Refused, $Totals.Blocked, $Totals.Unreach, $Totals.Canceled, $Totals.Closed
    $cols = @('목적지', '프로세스', '시도', '성공', '타임아웃', '거부', '차단', '도달불가', '취소', '종료', '진행중')
    if ($rows) { $text += ($rows | Format-Table -Property $cols -AutoSize | Out-String -Width 300) }
    else       { $text += "`r`n(감지된 연결 없음)`r`n" }

    Write-Host ''
    Write-Host $text -ForegroundColor White
    $text | Out-File -FilePath $SummaryPath -Encoding utf8
    Write-Host ('요약 저장 : {0}' -f $SummaryPath) -ForegroundColor White
}

# ============================================================
#  실행
# ============================================================
$origTitle = $null
try { $origTitle = $Host.UI.RawUI.WindowTitle } catch { }

$sw = [Diagnostics.Stopwatch]::StartNew()
$scanSw = New-Object Diagnostics.Stopwatch
$ExitCode = 0    # 0 = 정상, 1 = 오류로 중단 또는 정리 실패
try {
    Invoke-Recovery

    Write-Host '================================================================' -ForegroundColor White
    Write-Host (' 네트워크 연결 시도 실시간 모니터링 (TCP)  v' + $ScriptVersion) -ForegroundColor White
    Write-Host '================================================================' -ForegroundColor White
    Write-Host (' 로그 파일   : {0}' -f $OutputPath)
    Write-Host (' 조회 주기   : {0}ms   타임아웃 판정: SYN_SENT {1}초 이상' -f $IntervalMs, $TimeoutThresholdSec)
    if ($UseApi) {
        Write-Host ' 조회 방식   : Windows API (GetExtendedTcpTable)'
    } else {
        Write-Host ' 조회 방식   : Get-NetTCPConnection (대체 모드 - 조회가 느려 짧은 연결을 놓칠 수 있음)' -ForegroundColor Yellow
        Write-Host ('               API 사용 불가 사유: {0}' -f $ApiError) -ForegroundColor DarkYellow
    }

    if ($FirewallAudit) {
        Start-FirewallAudit
        $fwMsg = ' 방화벽 감사 : 사용 (보안로그 5157 차단 이벤트 수집'
        if ($Fw.Changed) { $fwMsg += ', 감사 정책 임시 활성화 -> 종료 시 원복)' } else { $fwMsg += ', 감사 정책 이미 활성 상태)' }
        Write-Host $fwMsg
        if ($Fw.PolicyWarning) { Write-Host ('               [주의] {0}' -f $Fw.PolicyWarning) -ForegroundColor Yellow }
        Write-Host ('               [주의] 보안 로그 최대 {0}MB ({1}). 이 도구가 쓰지 않는 수신 차단 이벤트도 보안 로그에 기록되므로,' -f $Fw.LogMaxMB, $Fw.LogMode) -ForegroundColor Yellow
        Write-Host  '                      트래픽이 많은 환경에서 장시간 실행하면 다른 보안 감사 기록이 덮어써질 수 있습니다.' -ForegroundColor Yellow
    }
    if ($Pktmon) {
        Start-PktmonCapture
        Write-Host (' pktmon      : 사용 (SYN/RST/ICMP 캡처, 원본: {0})' -f $PktRawPath)
    }

    $filterText = @()
    if ($RemoteAddress)   { $filterText += 'IP=' + ($RemoteAddress -join ',') }
    if ($PortFilter)      { $filterText += 'Port=' + ($PortFilter -join ',') }
    if ($ProcessName)     { $filterText += 'Proc=' + ($ProcessName -join ',') }
    if ($IncludeLoopback) { $filterText += '+Loopback' }
    if ($IncludeInbound)  { $filterText += '+Inbound' }
    if ($IncludeExisting) { $filterText += '+Existing' }
    if ($Brief)           { $filterText += '화면간략(-Brief)' }
    if (-not $filterText) { $filterText = @('없음 (송신 연결 전체)') }
    Write-Host (' 필터/옵션   : {0}' -f ($filterText -join '  '))
    if ($DurationSec -gt 0) { Write-Host (' 자동 종료   : {0}초 후' -f $DurationSec) }
    Write-Host ' 종료 방법   : Q 키 또는 Ctrl+C  (창을 X 로 닫으면 정리 작업이 생략되니 주의)' -ForegroundColor DarkGray
    Write-Host ''
    Write-Host ('{0,-12} {1,-12} {2,-22} {3,-22}    {4,-22} {5,-4} {6,9}  {7}' -f '시간', '상태', '프로세스(PID)', '출발지', '목적지', '시도', '경과', '[이벤트] 설명') -ForegroundColor White
    Write-Host ('-' * 140) -ForegroundColor DarkGray

    # 초기 스냅샷: 기존 연결은 기본적으로 제외
    $initSnap = $null
    for ($i = 0; $i -lt 5; $i++) {
        $initSnap = Get-TcpSnapshot
        if ($initSnap.Ok) { break }
        Start-Sleep -Milliseconds 200
    }
    if (-not $initSnap.Ok) { throw ('TCP 연결 테이블을 조회할 수 없습니다: {0}' -f $initSnap.Error) }

    $initListen = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($c in $initSnap.Rows) { if ($c.State -eq 'Listen') { [void]$initListen.Add([int]$c.LocalPort) } }
    foreach ($c in $initSnap.Rows) {
        $st = [string]$c.State
        if ($st -eq 'Listen' -or $st -eq 'Bound') { continue }
        $key = $c.Key
        if ($Tracked.ContainsKey($key) -or $Ignored.Contains($key)) { continue }
        if ($IncludeExisting) { Add-NewConnection $c $st $key $initListen $true }
        else { [void]$Ignored.Add($key) }
    }

    # ---------------- 메인 루프 ----------------
    while ($true) {
        if ($DurationSec -gt 0 -and $sw.Elapsed.TotalSeconds -ge $DurationSec) { break }
        if (Test-QuitKey) { break }

        $loopStart = Get-Date

        # PID 재사용 대비 프로세스 이름 캐시 주기적 초기화
        if (($loopStart - $ProcCacheReset).TotalSeconds -ge 60) { $ProcCache.Clear(); $ProcCacheReset = $loopStart }

        $scanSw.Restart()
        $snap = Get-TcpSnapshot
        $scanSw.Stop()

        if (-not $snap.Ok) {
            # 조회 실패: 이번 주기는 건너뜀 (연결이 사라진 것으로 오판하지 않음)
            $Scan.Failures++
            if ($snap.Error -ne $Scan.LastError -or ($Scan.Failures % 50) -eq 1) {
                Write-Host ('{0} [조회 실패 {1}회] {2}' -f (Get-Date).ToString('HH:mm:ss.fff'), $Scan.Failures, $snap.Error) -ForegroundColor DarkRed
            }
            $Scan.LastError = $snap.Error
        }
        else {
            $Scan.Count++
            $ms = $scanSw.Elapsed.TotalMilliseconds
            $Scan.TotalMs += $ms
            if ($ms -gt $Scan.MaxMs) { $Scan.MaxMs = $ms }

            $listenPorts = New-Object 'System.Collections.Generic.HashSet[int]'
            foreach ($c in $snap.Rows) { if ($c.State -eq 'Listen') { [void]$listenPorts.Add([int]$c.LocalPort) } }

            $seen = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($c in $snap.Rows) {
                $st = [string]$c.State
                if ($st -eq 'Listen' -or $st -eq 'Bound') { continue }
                $key = $c.Key
                if (-not $seen.Add($key)) { continue }
                if ($Ignored.Contains($key)) { continue }

                if ($Tracked.ContainsKey($key)) {
                    $e = $Tracked[$key]
                    if (Test-Reused $e $st ([int]$c.OwningProcess)) {
                        $Tracked.Remove($key)
                        Close-Connection $e '동일 주소/포트로 새 연결이 시작됨'
                        Add-NewConnection $c $st $key $listenPorts $false
                    } else {
                        Update-Connection $e $st
                    }
                }
                else {
                    Add-NewConnection $c $st $key $listenPorts $false
                }
            }

            # SYN_SENT 지속 시 재전송 횟수 추정 (pktmon 사용 시 루프백 외에는 실측값 사용)
            $now = Get-Date
            foreach ($e in @($Tracked.Values)) {
                if ($e.State -ne 'SynSent' -or $e.SynRetries -ge $MaxSynRetrans) { continue }
                if ($Pktmon -and -not $e.IsLoopback) { continue }
                $sec  = ($now - $e.FirstSeen).TotalSeconds
                $next = 3 * ([Math]::Pow(2, $e.SynRetries + 1) - 1)
                if ($sec -ge $next) {
                    $e.SynRetries++
                    Write-NetEvent $e 'RETRY' 'SYN_SENT' ('응답 없음 -> SYN 재전송 {0}회째 (추정)' -f $e.SynRetries)
                }
            }

            # 사라진 연결 처리 (종료 / 실패 판정)
            foreach ($key in @($Tracked.Keys)) {
                if (-not $seen.Contains($key)) {
                    $e = $Tracked[$key]
                    $Tracked.Remove($key)
                    Close-Connection $e
                }
            }
            $Ignored.IntersectWith($seen)
        }

        if ($Pkt.Started) { Read-PktmonOutput }
        if ($Fw.Enabled -and ($loopStart - $Fw.LastPoll).TotalMilliseconds -ge 500) {
            $Fw.LastPoll = $loopStart
            Read-FirewallEvents
        }
        Invoke-PendingFailures $false
        Invoke-Housekeeping
        Update-Title

        $wait = $IntervalMs - [int]((Get-Date) - $loopStart).TotalMilliseconds
        if ($wait -gt 0) { Start-Sleep -Milliseconds $wait }
    }
}
catch {
    $ExitCode = 1
    Write-Host ('[오류] {0}' -f $_.Exception.Message) -ForegroundColor Red
}
finally {
    $cleanOk = $true
    if ($Pkt.Started) {
        try { Stop-PktmonCapture } catch { $cleanOk = $false; Write-Host ('pktmon 정리 오류: {0}' -f $_) -ForegroundColor Red }
    }
    if ($Fw.Enabled) {
        try { Read-FirewallEvents } catch { }
    }
    try { Invoke-PendingFailures $true } catch { $ExitCode = 1; Write-Host ('판정 처리 오류: {0}' -f $_) -ForegroundColor Red }
    if ($Pktmon) {
        try { Invoke-FinalReconcile } catch { $ExitCode = 1; Write-Host ('사후 판정 오류: {0}' -f $_) -ForegroundColor Red }
    }
    if ($Fw.Changed) {
        try { Stop-FirewallAudit } catch { $cleanOk = $false; Write-Host ('감사 정책 원복 오류: {0}' -f $_) -ForegroundColor Red }
    }
    if (-not $cleanOk) {
        $ExitCode = 1
        Write-Host ('[주의] 정리 작업 일부가 실패했습니다. 관리자 권한으로 다시 실행하면 {0} 기준으로 자동 복구됩니다.' -f $RecoveryPath) -ForegroundColor Yellow
    }
    # 복구 파일은 그것을 만든 진단 실행(뮤텍스 보유자)만 정리 완료 시 삭제
    if ($cleanOk -and $DiagMutexOwned -and (Test-Path -LiteralPath $RecoveryPath)) {
        Remove-Item -LiteralPath $RecoveryPath -Force -ErrorAction SilentlyContinue
    }

    try { Write-Summary } catch { $ExitCode = 1; Write-Host ('요약 생성 오류: {0}' -f $_) -ForegroundColor Red }
    try { $Writer.Dispose() } catch { }
    try { $fileStream.Dispose() } catch { }
    if ($DiagMutex) {
        try { if ($DiagMutexOwned) { $DiagMutex.ReleaseMutex() } } catch { }
        try { $DiagMutex.Dispose() } catch { }
    }
    if ($origTitle) { try { $Host.UI.RawUI.WindowTitle = $origTitle } catch { } }
    Write-Host ('로그 저장 : {0}' -f $OutputPath) -ForegroundColor White
}
exit $ExitCode
