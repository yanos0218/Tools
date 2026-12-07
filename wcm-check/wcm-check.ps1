<#
.SYNOPSIS
  Windows Connection Manager (Wcmsvc) 대화형 진단/복구 스크립트 (Windows 11, PowerShell 5.1 이상)

.DESCRIPTION
  체인: nsiproxy(드라이버) -> nsi -> wcmsvc -> wlansvc  (+ rpcss, ndisuio, nativewifip)

  실행하면 메뉴가 표시됩니다.
    1) 진단  : 진단 결과를 보여주고, 정상이 아니면 복구 여부를 묻습니다 (Y/N). 정상이면 그대로 종료.
    2) 복구  : 진단 후 단계적으로 복구합니다.
               1단계 서비스 시작 유형 복구 + 서비스 시작
               -> 해결 안 되면 2단계 Wcmsvc 의존 목록 복원 (Y/N)
               -> 해결 안 되면 3단계 DISM/SFC (Y/N)
               복구 후 "복구 전/후 비교" 와 "재진단" 결과를 보여줍니다.
    3) 백업 복원 : 백업(.reg) 세트를 골라(기본 최신) 한 번에 복원
    0) 종료
  판정은 '문제'(복구 필요)와 '참고'(정상일 수도 있음)로 구분합니다. 재부팅 대기 상태를 점검하고,
  복구 전/후에 재부팅 여부를 묻습니다 (Y/N).
  진단에는 네트워크 어댑터/비Microsoft 구성 요소 점검과 시작 지연(타임아웃) 안내가 포함됩니다 (참고용, 자동 변경 없음).
  작업이 끝나면 Enter 로 메뉴로 돌아가며, 0 을 선택해야 종료됩니다. 종료 후에도 Enter 를 누를 때까지 창을 닫지 않습니다.
  복구 전에 '변경 예정 목록'을 보여주고, 진단에는 이벤트 기반 '원인 후보 요약'이 포함됩니다.

  로그 파일은 만들지 않습니다. (복구 시 레지스트리 .reg 백업만 생성)
  백업 위치: %TEMP%\WcmRepair. 실행할 때마다 최근 3개 세트와 가장 처음 세트만 남기고 나머지는 자동 삭제.

#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'

# 이 스크립트의 버전. 릴리즈 때 CHANGELOG.md 의 버전과 함께 고친다. 메뉴 제목에 표시된다.
$ScriptVersion = '0.1.0'

# ---- 제한된 언어 모드(스마트 앱 컨트롤/WDAC 등) 검사: .NET 호출이 막히면 동작할 수 없음
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Host '[FAIL] PowerShell 이 제한된 언어 모드(ConstrainedLanguage)로 실행 중입니다.' -ForegroundColor Red
    Write-Host '       스마트 앱 컨트롤/앱 제어 정책이 스크립트를 제한하고 있어 이 스크립트를 실행할 수 없습니다.' -ForegroundColor Red
    Write-Host '       Windows 보안 > 앱 및 브라우저 컨트롤 > 스마트 앱 컨트롤 설정을 확인하거나, 아래 명령을 관리자 CMD 에서 직접 실행하세요:' -ForegroundColor Yellow
    Write-Host '       sc qc wcmsvc  /  sc qc nsi  /  net start nsi  /  net start wcmsvc' -ForegroundColor Yellow
    Read-Host 'Enter 키를 누르면 종료합니다' | Out-Null
    exit 4
}

# ================================================================ 공통 출력/입력
function Write-Section([string]$Text) {
    Write-Host ''
    Write-Host ('=' * 70) -ForegroundColor DarkCyan
    Write-Host (' ' + $Text) -ForegroundColor Cyan
    Write-Host ('=' * 70) -ForegroundColor DarkCyan
}
function Write-Ok([string]$Text)   { Write-Host ('[ OK ] ' + $Text) -ForegroundColor Green }
function Write-Warn([string]$Text) { Write-Host ('[WARN] ' + $Text) -ForegroundColor Yellow }
function Write-Bad([string]$Text)  { Write-Host ('[FAIL] ' + $Text) -ForegroundColor Red }
function Write-Info([string]$Text) { Write-Host ('[INFO] ' + $Text) -ForegroundColor Gray }

function Read-YesNo([string]$Question) {
    # Y/N 질문. 빈 입력은 N. 입력이 불가능한 환경이면 $false
    while ($true) {
        try {
            $ans = Read-Host ($Question + ' [Y/N]')
        } catch {
            return $false
        }
        if ($null -eq $ans) { return $false }
        switch ($ans.Trim().ToLowerInvariant()) {
            'y'      { return $true }
            'yes'    { return $true }
            '예'     { return $true }
            'n'      { return $false }
            'no'     { return $false }
            ''       { return $false }
            '아니오' { return $false }
            default  { Write-Host 'Y 또는 N 으로 입력하세요.' -ForegroundColor Yellow }
        }
    }
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ================================================================ 대상 정의
# Expected = 기본 시작 유형 (Win32_BaseService.StartMode 값)
$Targets = @(
    [pscustomobject]@{ Name = 'rpcss';       Expected = 'Auto';   Core = $false; Note = 'RPC (변경 불가, 점검만)' },
    [pscustomobject]@{ Name = 'nsiproxy';    Expected = 'System'; Core = $false; Note = 'NSI Proxy 드라이버' },
    [pscustomobject]@{ Name = 'nsi';         Expected = 'Auto';   Core = $true;  Note = 'Network Store Interface Service' },
    [pscustomobject]@{ Name = 'Wcmsvc';      Expected = 'Auto';   Core = $true;  Note = 'Windows Connection Manager' },
    [pscustomobject]@{ Name = 'Ndisuio';     Expected = 'Manual'; Core = $false; Note = 'NDIS Usermode I/O (WLAN 의존)' },
    [pscustomobject]@{ Name = 'nativewifip'; Expected = 'Manual'; Core = $false; Note = 'Native WiFi Filter (WLAN 의존)' },
    [pscustomobject]@{ Name = 'WlanSvc';     Expected = 'Auto';   Core = $true;  Note = 'WLAN AutoConfig (WCM 에 의존)' }
)
$WcmDefaultDepends = @('RpcSs', 'NSI')

# ================================================================ 조회 함수
function Test-SameSet([string[]]$A, [string[]]$B) {
    $x = @($A | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
    $y = @($B | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() } | Sort-Object -Unique)
    return (($x -join '|') -eq ($y -join '|'))
}

function Get-SvcInfo([string]$Name) {
    try {
        return Get-CimInstance -ClassName Win32_BaseService -Filter ("Name='{0}'" -f $Name) -ErrorAction Stop
    } catch {
        return $null
    }
}

function Get-DependOn([string]$Name) {
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + $Name
    try {
        $key = Get-ItemProperty -Path $path -ErrorAction Stop
    } catch {
        return @()
    }
    if ($key.PSObject.Properties['DependOnService']) {
        return @($key.DependOnService | Where-Object { $_ })
    }
    return @()
}

function Get-DependencyTree([string]$Name, [hashtable]$Visited, [int]$Depth) {
    $rows = @()
    foreach ($dep in (Get-DependOn $Name)) {
        if ($dep.StartsWith('+')) { continue }
        $key = $dep.ToLowerInvariant()
        if ($Visited.ContainsKey($key)) { continue }
        $Visited[$key] = $true
        $info = Get-SvcInfo $dep
        $rows += [pscustomobject]@{
            Depth = $Depth
            Name  = $dep
            State = $(if ($info) { $info.State } else { 'NOT FOUND' })
            Start = $(if ($info) { $info.StartMode } else { '-' })
        }
        $rows += Get-DependencyTree -Name $dep -Visited $Visited -Depth ($Depth + 1)
    }
    return $rows
}

function Get-Snapshot {
    # 이름 -> 'State / StartMode' 문자열
    $snap = @{}
    foreach ($t in $Targets) {
        $info = Get-SvcInfo $t.Name
        if ($info) { $snap[$t.Name] = ('{0} / {1}' -f $info.State, $info.StartMode) }
        else       { $snap[$t.Name] = 'NOT FOUND' }
    }
    $snap['Wcmsvc.DependOn'] = ((Get-DependOn 'Wcmsvc') -join ', ')
    return $snap
}

function Test-HasWifiAdapter {
    # $true / $false / $null(알 수 없음)
    try {
        $ad = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object {
            ($_.InterfaceDescription -match 'Wireless|Wi-?Fi|WLAN|802\.11') -or ($_.PhysicalMediaType -match '802\.11')
        })
        return ($ad.Count -gt 0)
    } catch {
        return $null
    }
}

function Get-BootTime {
    try {
        return (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    } catch {
        return (Get-Date).AddDays(-7)
    }
}

function Get-PendingReboot {
    # 재부팅 대기 사유 목록 (없으면 빈 배열)
    $reasons = @()
    $cbs = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\'
    $checks = @(
        @{ Path = ($cbs + 'RebootPending');    Text = 'CBS RebootPending (구성 요소 변경 후 재부팅 대기)' },
        @{ Path = ($cbs + 'RebootInProgress'); Text = 'CBS RebootInProgress (재부팅 진행 중)' },
        @{ Path = ($cbs + 'PackagesPending');  Text = 'CBS PackagesPending (패키지 설치 대기)' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'; Text = 'Windows Update RebootRequired (업데이트 후 재부팅 필요)' }
    )
    foreach ($c in $checks) {
        if (Test-Path -LiteralPath $c.Path) { $reasons += $c.Text }
    }
    return $reasons
}

function Test-PendingFileRename {
    # 약한 신호: 설치 프로그램 등이 남겨 두는 경우가 흔해 재부팅 필수 판단에는 쓰지 않음 (참고 표시만)
    try {
        $v = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction Stop).PendingFileRenameOperations
        return [bool]$v
    } catch {
        return $false
    }
}

function Test-EventDataInChain([string[]]$Data, [string[]]$Names) {
    # 이벤트의 EventData 값 중 하나가 체인 서비스 이름/표시 이름과 '정확히' 같으면 $true.
    # 메시지 문장에서 부분 일치로 찾으면 짧은 이름(nsi)이 Extensible, Licensing 같은 단어에도 걸린다.
    foreach ($v in @($Data)) {
        if ([string]::IsNullOrWhiteSpace($v)) { continue }
        $x = $v.Trim()
        foreach ($n in @($Names)) {
            if ($x -ieq $n) { return $true }
        }
    }
    return $false
}

function Get-ChainEvents([datetime]$Since) {
    # 체인 서비스와 관련된 SCM 오류 이벤트 (Since 이후)
    $names = @()
    foreach ($t in $Targets) {
        $names += $t.Name
        $info = Get-SvcInfo $t.Name
        if ($info -and $info.DisplayName) { $names += $info.DisplayName }
    }
    $names = @($names | Where-Object { $_ })
    $events = $null
    try {
        $events = Get-WinEvent -FilterHashtable @{
            LogName      = 'System'
            ProviderName = 'Service Control Manager'
            Id           = 7000, 7001, 7009, 7011, 7023, 7024, 7031, 7034, 7044
            StartTime    = $Since
        } -MaxEvents 1000 -ErrorAction SilentlyContinue
    } catch {
        $events = $null
    }
    if (-not $events) { return @() }
    return @($events | Where-Object { Test-EventDataInChain -Data @(Get-EventData $_) -Names $names })
}

function Get-Assessment([int]$EventCount) {
    # Problems = 복구가 필요한 문제 / Notes = 참고 (정상일 수도 있는 항목)
    $problems = New-Object System.Collections.ArrayList
    $notes = New-Object System.Collections.ArrayList
    $hasWifi = Test-HasWifiAdapter
    $wlanParts = @('nativewifip', 'wlansvc', 'ndisuio')

    foreach ($t in $Targets) {
        $info = Get-SvcInfo $t.Name
        $isWlanPart = ($wlanParts -contains $t.Name.ToLowerInvariant())

        if (-not $info) {
            if ($isWlanPart) {
                if ($hasWifi -eq $true) {
                    [void]$problems.Add(('{0}: 존재하지 않음 (무선 어댑터가 있는데 WLAN 구성 요소가 없음: 시스템 파일 손상 가능)' -f $t.Name))
                } else {
                    [void]$notes.Add(('{0}: 존재하지 않음 (무선 어댑터가 없는 PC 라면 정상)' -f $t.Name))
                }
            } else {
                [void]$problems.Add(('{0}: 서비스/드라이버가 존재하지 않음 (시스템 파일 손상 가능)' -f $t.Name))
            }
            continue
        }

        if ($info.StartMode -eq 'Disabled') {
            [void]$problems.Add(("{0}: 시작 유형이 '사용 안 함'" -f $t.Name))
            continue
        }

        $mustRun = (@('rpcss', 'nsi', 'nsiproxy') -contains $t.Name.ToLowerInvariant())
        if ($mustRun -and $info.State -ne 'Running') {
            [void]$problems.Add(('{0}: 실행 중이 아님 (State={1})' -f $t.Name, $info.State))
        }
        if ($t.Name -ieq 'Wcmsvc' -and $info.State -ne 'Running') {
            if ($info.StartMode -eq 'Auto') {
                [void]$problems.Add(('Wcmsvc: 자동 시작인데 실행 중이 아님 (State={0})' -f $info.State))
            } else {
                [void]$notes.Add(('Wcmsvc: 중지 상태 (시작 유형 {0}). 트리거 시작 서비스라면 정상일 수 있으나, 네트워크 오류가 있다면 복구를 실행해 보세요.' -f $info.StartMode))
            }
        }
        if ($t.Name -ieq 'WlanSvc' -and $info.State -ne 'Running' -and $info.StartMode -eq 'Auto') {
            if ($hasWifi -eq $true) {
                [void]$problems.Add('WlanSvc: 자동 시작이고 무선 어댑터가 있는데 실행 중이 아님')
            } else {
                [void]$notes.Add('WlanSvc: 중지 상태 (무선 어댑터가 없거나 확인할 수 없음)')
            }
        }
    }

    # 의존 트리에 존재하지 않거나(없음) 사용 안 함인 항목
    $chainNames = @($Targets | ForEach-Object { $_.Name.ToLowerInvariant() })
    foreach ($root in @('Wcmsvc', 'WlanSvc')) {
        if (-not (Get-SvcInfo $root)) { continue }
        foreach ($r in @(Get-DependencyTree -Name $root -Visited @{} -Depth 1)) {
            if ($r.State -eq 'NOT FOUND') {
                $msg = ('{0} 의 의존 항목 {1}: 존재하지 않음 -> {0} 시작 불가 (오류 1068 원인)' -f $root, $r.Name)
                if (-not $problems.Contains($msg)) { [void]$problems.Add($msg) }
            } elseif ($r.Start -eq 'Disabled' -and ($chainNames -notcontains $r.Name.ToLowerInvariant())) {
                $msg = ('{0} 의 의존 항목 {1}: 사용 안 함 -> {0} 시작 불가 (오류 1068 원인)' -f $root, $r.Name)
                if (-not $problems.Contains($msg)) { [void]$problems.Add($msg) }
            }
        }
    }

    $dep = @(Get-DependOn 'Wcmsvc')
    if (-not (Test-SameSet $WcmDefaultDepends $dep)) {
        [void]$notes.Add(('Wcmsvc 의존 목록이 일반적인 값과 다름: 현재 [{0}] / 일반 [{1}]. 서비스가 정상이면 무시해도 됩니다.' -f ($dep -join ', '), ($WcmDefaultDepends -join ', ')))
    }
    if ($EventCount -gt 0) {
        [void]$notes.Add(('기준 시각 이후 관련 오류 이벤트 {0}건 (위 3번 참조). 현재 상태가 정상이면 이미 복구된 과거 오류일 수 있습니다.' -f $EventCount))
    }
    return [pscustomobject]@{ Problems = @($problems); Notes = @($notes) }
}

# ================================================================ 진단 출력
function Write-Indented([string]$Text, [string]$Indent = '  ') {
    # 여러 줄 텍스트의 각 줄 앞에 같은 들여쓰기를 붙여 출력 (섹션 간 정렬 통일)
    foreach ($l in ($Text -split '\r?\n')) { Write-Host ($Indent + $l) }
}

function Show-State {
    $table = foreach ($t in $Targets) {
        $info = Get-SvcInfo $t.Name
        [pscustomobject]@{
            Name      = $t.Name
            State     = $(if ($info) { $info.State } else { 'NOT FOUND' })
            StartMode = $(if ($info) { $info.StartMode } else { '-' })
            Expected  = $t.Expected
            Note      = $t.Note
        }
    }
    Write-Indented (($table | Format-Table -AutoSize | Out-String).Trim())
}

function Add-TreePrefix($Rows) {
    # DFS 순서의 행(Depth 포함)에 트리 연결선 접두사(Prefix)를 추가
    $Rows = @($Rows)
    for ($i = 0; $i -lt $Rows.Count; $i++) {
        $isLast = $true
        for ($j = $i + 1; $j -lt $Rows.Count; $j++) {
            if ($Rows[$j].Depth -lt $Rows[$i].Depth) { break }
            if ($Rows[$j].Depth -eq $Rows[$i].Depth) { $isLast = $false; break }
        }
        $Rows[$i] | Add-Member -NotePropertyName IsLast -NotePropertyValue $isLast -Force
    }
    $lastAtDepth = @{}
    foreach ($r in $Rows) {
        $prefix = ''
        for ($d = 1; $d -lt $r.Depth; $d++) {
            if ($lastAtDepth[$d]) { $prefix += '   ' } else { $prefix += ([string][char]0x2502) + '  ' }
        }
        if ($r.IsLast) { $branch = ([string][char]0x2514) + ([string][char]0x2500) + ' ' }
        else           { $branch = ([string][char]0x251C) + ([string][char]0x2500) + ' ' }
        $r | Add-Member -NotePropertyName Prefix -NotePropertyValue ($prefix + $branch) -Force
        $lastAtDepth[$r.Depth] = $r.IsLast
    }
}

function Show-Dependencies {
    foreach ($root in @('Wcmsvc', 'WlanSvc')) {
        Write-Host ("  [{0}] 가 의존하는 항목:" -f $root) -ForegroundColor White
        $rows = @(Get-DependencyTree -Name $root -Visited @{} -Depth 1)
        if ($rows.Count -eq 0) {
            Write-Info '  (의존 항목 없음 또는 서비스 없음)'
            continue
        }
        # 트리 연결선 + 이름 열 너비를 맞춰서 State=/Start= 가 세로로 정렬되게 함
        Add-TreePrefix $rows
        $w = 0
        foreach ($r in $rows) {
            $len = 2 + $r.Prefix.Length + $r.Name.Length
            if ($len -gt $w) { $w = $len }
        }
        foreach ($r in $rows) {
            $label = ('  ' + $r.Prefix + $r.Name).PadRight($w)
            $line = '{0}  State={1}  Start={2}' -f $label, ([string]$r.State).PadRight(9), $r.Start
            if ($r.State -eq 'Running' -or ($r.State -eq 'Stopped' -and $r.Start -eq 'Manual')) {
                Write-Host $line -ForegroundColor Gray
            } elseif ($r.State -eq 'NOT FOUND' -or $r.Start -eq 'Disabled') {
                Write-Host $line -ForegroundColor Red
            } else {
                Write-Host $line -ForegroundColor Yellow
            }
        }
    }
}

function Show-Events($Hits) {
    $Hits = @($Hits)
    if ($Hits.Count -eq 0) {
        Write-Ok '기준 시각 이후 관련 오류 이벤트 없음'
        return
    }
    foreach ($e in ($Hits | Select-Object -First 15)) {
        $msg = ($e.Message -replace '\s+', ' ')
        if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) + '...' }
        Write-Host ('{0:yyyy-MM-dd HH:mm:ss}  ID={1}  {2}' -f $e.TimeCreated, $e.Id, $msg) -ForegroundColor Yellow
    }
    if ($Hits.Count -gt 15) { Write-Info ('(외 {0}건 생략)' -f ($Hits.Count - 15)) }
}

function Get-EventData($EventRecord) {
    # 이벤트 XML 의 EventData 값을 순서대로 반환 (언어와 무관하게 서비스 이름 추출)
    try {
        $x = [xml]$EventRecord.ToXml()
        return @($x.Event.EventData.Data | ForEach-Object { [string]$_.InnerText })
    } catch {
        return @()
    }
}

function Get-CauseSummary($Hits) {
    # 이벤트를 (서비스, 유형)별로 묶어 최근 순 최대 5줄로 요약
    $order = New-Object System.Collections.ArrayList
    $info = @{}
    foreach ($e in @(@($Hits) | Sort-Object TimeCreated -Descending)) {
        $d = @(Get-EventData $e)
        if ($d.Count -lt 1) { continue }
        $svc = $d[0]
        $text = $null
        switch ([int]$e.Id) {
            7000 { $text = ('{0}: 서비스 시작 실패' -f $svc) }
            7001 { if ($d.Count -ge 2) { $text = ('{0}: 의존 서비스 [{1}] 가 시작되지 못해 시작 불가' -f $svc, $d[1]) } }
            7009 { $text = ('{0}: 시작 대기 시간 초과(타임아웃)' -f $svc) }
            7011 { $text = ('{0}: 응답 대기 시간 초과(타임아웃)' -f $svc) }
            7023 { $text = ('{0}: 오류와 함께 종료됨' -f $svc) }
            7024 { $text = ('{0}: 서비스 고유 오류로 종료됨' -f $svc) }
            7031 { $text = ('{0}: 예기치 않게 종료됨' -f $svc) }
            7034 { $text = ('{0}: 예기치 않게 종료됨' -f $svc) }
            7044 { $text = ('{0}: 관련 이벤트 7044 (세부 내용은 위 이벤트 목록 참조)' -f $svc) }
        }
        if (-not $text) { continue }
        if (-not $info.ContainsKey($text)) {
            $info[$text] = [pscustomobject]@{ Count = 0; Last = $e.TimeCreated }
            [void]$order.Add($text)
        }
        $info[$text].Count++
    }
    $lines = @()
    foreach ($t in @($order | Select-Object -First 5)) {
        $lines += ('{0:MM-dd HH:mm}  {1} ({2}회)' -f $info[$t].Last, $t, $info[$t].Count)
    }
    return $lines
}

function Get-NetworkCheck {
    # 물리 어댑터 상태, 장치 오류 코드, 비Microsoft 네트워크 구성 요소(VPN/보안 프로그램 등)를 수집
    # 이 스크립트로 고칠 수 없는 항목이므로 결과는 '참고'로만 쓴다.
    $rows = $null
    $notes = @()
    $third = @()

    try {
        $rows = @()
        foreach ($a in @(Get-NetAdapter -Physical -ErrorAction Stop)) {
            $rows += [pscustomobject]@{ Name = [string]$a.Name; Status = [string]$a.Status; Type = [string]$a.PhysicalMediaType }
            if ($a.Status -eq 'Disabled') {
                $notes += ("어댑터 '{0}': 사용 안 함 상태입니다. 의도한 것이 아니라면 사용으로 바꾸세요." -f $a.Name)
            } elseif ($a.Status -eq 'Not Present') {
                $notes += ("어댑터 '{0}': 장치가 인식되지 않습니다(Not Present). 연결/드라이버를 확인하세요." -f $a.Name)
            }
        }
    } catch {
        $rows = $null
    }

    try {
        foreach ($d in @(Get-CimInstance -ClassName Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' -ErrorAction Stop)) {
            $code = [int]$d.ConfigManagerErrorCode
            if ($code -eq 0) { continue }
            if ($code -eq 22) {
                $notes += ("어댑터 '{0}': 장치 관리자에서 사용 안 함 (코드 22)" -f $d.Name)
            } else {
                $notes += ("조치 필요(수동): 어댑터 '{0}' 의 장치 관리자 오류 코드 {1} -> 드라이버 업데이트/재설치를 확인하세요." -f $d.Name, $code)
            }
        }
    } catch { }

    try {
        $bind = @(Get-NetAdapterBinding -AllBindings -ErrorAction Stop | Where-Object { $_.ComponentID -notmatch '^(ms_|vms_)' })
        foreach ($c in @($bind | Sort-Object ComponentID -Unique)) {
            $third += ('{0} ({1})' -f $c.DisplayName, $c.ComponentID)
        }
    } catch { }
    if ($third.Count -gt 0) {
        $notes += ('비Microsoft 네트워크 구성 요소 {0}개 (VPN/보안 프로그램 등). 네트워크 서비스 시작 문제가 계속되면 일시적으로 제거/비활성화해 원인인지 확인해 보세요.' -f $third.Count)
    }
    return [pscustomobject]@{ Adapters = $rows; ThirdParty = @($third); Notes = @($notes) }
}

function Show-NetworkCheck($Net) {
    if ($null -eq $Net.Adapters) {
        Write-Info '네트워크 어댑터 정보를 가져오지 못했습니다.'
    } elseif (@($Net.Adapters).Count -eq 0) {
        Write-Info '물리 네트워크 어댑터가 없습니다.'
    } else {
        Write-Indented (($Net.Adapters | Format-Table -AutoSize | Out-String).Trim())
    }
    if (@($Net.ThirdParty).Count -gt 0) {
        Write-Host ''
        Write-Host '  비Microsoft 네트워크 구성 요소:' -ForegroundColor White
        $cnt = @($Net.ThirdParty).Count
        $idx = 0
        foreach ($t in $Net.ThirdParty) {
            $idx++
            if ($idx -eq $cnt) { $branch = ([string][char]0x2514) + ([string][char]0x2500) + ' ' }
            else               { $branch = ([string][char]0x251C) + ([string][char]0x2500) + ' ' }
            Write-Host ('  ' + $branch + $t)
        }
    } else {
        Write-Ok '비Microsoft 네트워크 구성 요소 없음 (또는 확인 불가)'
    }
}

function Get-TimeoutNotes($Events) {
    # 시작 지연(타임아웃) 계열 이벤트(7009/7011)가 있으면 안내. 설정은 자동으로 바꾸지 않는다.
    $notes = @()
    $hits = @(@($Events) | Where-Object { $_.Id -in 7009, 7011 })
    if ($hits.Count -eq 0) { return $notes }
    $cur = $null
    try {
        $cur = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name 'ServicesPipeTimeout' -ErrorAction Stop).ServicesPipeTimeout
    } catch { }
    if ($null -ne $cur) { $curText = ('{0} ms' -f $cur) } else { $curText = '설정 없음 (기본값 사용, 보통 30초로 알려져 있음)' }
    $notes += ('시작 지연(타임아웃) 이벤트 {0}건 (7009/7011): 서비스 설정 문제가 아니라 부팅 시 서비스 응답 지연일 수 있습니다.' -f $hits.Count)
    $notes += ('ServicesPipeTimeout 현재 값: {0}. 값을 늘리면 오류 메시지만 사라지고 문제는 남은 사례가 있어 임시 조치로만 권장하며, 이 스크립트는 값을 바꾸지 않습니다.' -f $curText)
    $notes += '시작 지연이 반복되면 Windows 최신 업데이트 설치, 최근 설치한 보안 프로그램/드라이버 점검, 그룹 정책(ADMX) 파일 권한을 확인해 보세요.'
    return $notes
}

function Invoke-Diagnosis([string]$Title) {
    Write-Section ($Title + ' - 1) 서비스 상태')
    Show-State
    Write-Section ($Title + ' - 2) 의존 서비스 트리')
    Show-Dependencies
    Write-Section ($Title + ' - 3) 관련 이벤트 (기준: ' + $script:EventSince.ToString('yyyy-MM-dd HH:mm') + ' 이후)')
    $events = @(Get-ChainEvents -Since $script:EventSince)
    Show-Events $events
    $cause = @(Get-CauseSummary $events)
    if ($cause.Count -gt 0) {
        Write-Host '  원인 후보 (이벤트 기반 요약, 최근 순):' -ForegroundColor White
        foreach ($c in $cause) { Write-Host ('   - ' + $c) -ForegroundColor Yellow }
    }
    Write-Section ($Title + ' - 4) 네트워크 어댑터 / 비Microsoft 구성 요소')
    $net = Get-NetworkCheck
    Show-NetworkCheck $net
    Write-Section ($Title + ' - 5) 판정')
    $a = Get-Assessment -EventCount $events.Count
    $allNotes = @($a.Notes) + @(Get-TimeoutNotes $events) + @($net.Notes)
    $pending = @(Get-PendingReboot)
    if ($a.Problems.Count -eq 0) {
        Write-Ok '복구가 필요한 문제는 발견되지 않았습니다.'
    } else {
        foreach ($p in $a.Problems) { Write-Warn ('문제: ' + $p) }
    }
    foreach ($n in $allNotes) { Write-Info ('참고: ' + $n) }
    foreach ($r in $pending) { Write-Warn ('재부팅 대기: ' + $r) }
    if (Test-PendingFileRename) {
        Write-Info '참고: PendingFileRenameOperations 가 있습니다. 설치 프로그램 등이 남기는 경우가 흔해 재부팅이 필수는 아닙니다.'
    }
    $wcm = Get-SvcInfo 'Wcmsvc'
    $running = [bool]($wcm -and $wcm.State -eq 'Running')
    if ($running) { Write-Ok 'Wcmsvc 실행 중' }
    else { Write-Warn ('Wcmsvc 가 실행 중이 아닙니다.' + $(if ($wcm) { ' (시작 유형: ' + $wcm.StartMode + ')' } else { ' (서비스 없음)' })) }
    return [pscustomobject]@{ Problems = @($a.Problems); Notes = @($allNotes); WcmRunning = $running; PendingReboot = @($pending) }
}

# ---- 재부팅 관련
function Request-Reboot {
    & shutdown.exe /r /t 30 /c "WCM repair script: restarting" | Out-Null
    if ($LASTEXITCODE -eq 0) {
        Write-Warn '30초 후 재부팅됩니다. 취소하려면 새 터미널(또는 Win+R)에서: shutdown /a'
        $script:ExitRequested = $true
        return $true
    }
    Write-Bad '재부팅 예약에 실패했습니다. 직접 재부팅하세요.'
    return $false
}

function Invoke-RebootAdvice([bool]$Failed) {
    # 재부팅이 필요/권장되는 경우에만 한 번 묻는다.
    $pending = @(Get-PendingReboot)
    if (-not ($script:RebootAdvised -or $pending.Count -gt 0 -or $Failed)) { return }
    Write-Section '재부팅 권장'
    if ($script:RebootAdvised) { Write-Info '서비스 설정/복원/시스템 파일 복구가 실행되어 재부팅 후 적용 상태를 확인하는 것이 좋습니다.' }
    foreach ($r in $pending) { Write-Warn ('재부팅 대기: ' + $r) }
    if ($Failed) { Write-Warn 'Wcmsvc 가 아직 정상 실행되지 않아, 재부팅 후 다시 진단해 보는 것을 권장합니다.' }
    if (Read-YesNo '지금 재부팅할까요? (저장하지 않은 작업이 있으면 N 을 선택하세요)') {
        [void](Request-Reboot)
    } else {
        Write-Info '나중에 직접 재부팅하세요. 재부팅 후 이 스크립트로 다시 진단할 수 있습니다.'
    }
}

# ================================================================ 복구 함수
function Get-BackupDirPath {
    return (Join-Path $env:TEMP 'WcmRepair')
}

function Get-WorkDir {
    $dir = Get-BackupDirPath
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
    return $dir
}

$BackupKeepNewest = 3   # 최근 세트를 몇 개 남길지 (가장 처음 세트는 별도로 항상 남김)

function Remove-OldBackupSets([string]$Dir) {
    # 이 스크립트가 만든 백업(이름_yyyyMMdd_HHmmss.reg) 중 '최근 N개 + 가장 처음 1개' 세트만 남기고 삭제
    # 가장 처음 세트 = 이 스크립트가 처음 복구하기 전의 상태. 복구를 여러 번 해도 처음 상태로 돌아갈 수 있게 보존한다.
    if (-not (Test-Path -LiteralPath $Dir)) { return }
    $items = @()
    foreach ($f in @(Get-ChildItem -LiteralPath $Dir -Filter '*.reg' -File -ErrorAction SilentlyContinue)) {
        if ($f.Name -match '^.+_(?<s>\d{8}_\d{6})\.reg$') {
            $items += [pscustomobject]@{ File = $f; Stamp = $Matches['s'] }
        }
    }
    if ($items.Count -eq 0) { return }
    $stamps = @($items | ForEach-Object { $_.Stamp } | Sort-Object -Unique)
    $keep = @($stamps | Select-Object -Last $BackupKeepNewest) + @($stamps[0])
    foreach ($it in $items) {
        if ($keep -notcontains $it.Stamp) {
            Remove-Item -LiteralPath $it.File.FullName -Force -ErrorAction SilentlyContinue
        }
    }
}

function Backup-ServiceKeys([string]$Dir, [string]$Stamp) {
    Write-Section '복구 준비) 레지스트리 백업'
    foreach ($t in $Targets) {
        if ($t.Name -ieq 'rpcss') { continue }   # 변경하지 않으므로 백업 불필요
        $regPath = 'HKLM\SYSTEM\CurrentControlSet\Services\' + $t.Name
        if (-not (Test-Path -LiteralPath ('Registry::' + $regPath))) { continue }
        $file = Join-Path $Dir ('{0}_{1}.reg' -f $t.Name, $Stamp)
        & reg.exe export $regPath $file /y 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Write-Ok ('백업: ' + $file) }
        else { Write-Warn ('백업 실패: ' + $t.Name) }
    }
    Remove-OldBackupSets -Dir $Dir
    Write-Info ('백업은 최근 {0}개 세트와 가장 처음 세트를 남기고 나머지는 삭제합니다. (복원: 메뉴 3번)' -f $BackupKeepNewest)
}

function Get-BackupSets {
    $dir = Get-WorkDir
    $sets = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -Filter '*.reg' -File -ErrorAction SilentlyContinue)) {
        if ($f.Name -match '^(?<n>.+)_(?<s>\d{8}_\d{6})\.reg$') {
            $st = $Matches['s']
            if (-not $sets.ContainsKey($st)) { $sets[$st] = @() }
            $sets[$st] += $f
        }
    }
    return $sets
}

function Show-Menu {
    Write-Section ('WCM 진단/복구 메뉴  v' + $ScriptVersion)
    Write-Host '  1) 진단  (이상이 있으면 복구 여부를 물어봄)'
    Write-Host '  2) 복구  (서비스 설정부터 단계적으로 시도)'
    Write-Host '  3) 백업 복원  (백업 세트를 골라 복원)'
    Write-Host '  0) 종료'
    while ($true) {
        try { $c = Read-Host '번호를 선택하세요' } catch { return '0' }
        if ($null -eq $c) { return '0' }
        $c = $c.Trim()
        if (@('0', '1', '2', '3') -contains $c) { return $c }
        Write-Host '0 ~ 3 중에서 선택하세요.' -ForegroundColor Yellow
    }
}

function Invoke-Restore([bool]$IsAdmin) {
    Write-Section '레지스트리 백업 복원 (한 세트 일괄)'
    if (-not $IsAdmin) {
        Write-Bad '복원에는 관리자 권한이 필요합니다. 관리자 터미널에서 실행하세요.'
        return 3
    }
    $sets = Get-BackupSets
    if ($sets.Count -eq 0) {
        Write-Warn ('백업이 없습니다: ' + (Get-WorkDir))
        return 1
    }
    $ids = @($sets.Keys | Sort-Object)
    $stamp = [string]$ids[-1]
    if ($ids.Count -gt 1) {
        # 세트가 여럿이면 목록을 보여주고 고르게 한다. 입력이 없으면 최신 세트.
        Write-Host '  백업 세트 (번호가 클수록 최근):'
        for ($i = 0; $i -lt $ids.Count; $i++) {
            $tag = ''
            if ($i -eq 0) { $tag = ' (가장 처음)' } elseif ($i -eq $ids.Count - 1) { $tag = ' (최신)' }
            Write-Host ('   {0}) {1}{2}  파일 {3}개' -f ($i + 1), $ids[$i], $tag, @($sets[$ids[$i]]).Count)
        }
        $picked = $false
        while (-not $picked) {
            try { $ans = Read-Host ('복원할 세트 번호를 입력하세요 (Enter = 최신, 0 = 취소)') } catch { $ans = '0' }
            if ($null -eq $ans) { $ans = '0' }
            $ans = $ans.Trim()
            if ($ans -eq '') { $picked = $true }
            elseif ($ans -eq '0') { Write-Info '복원을 취소했습니다. 변경된 것은 없습니다.'; return 0 }
            elseif ($ans -match '^\d+$' -and [int]$ans -ge 1 -and [int]$ans -le $ids.Count) { $stamp = [string]$ids[[int]$ans - 1]; $picked = $true }
            else { Write-Host ('0 ~ {0} 중에서 선택하세요.' -f $ids.Count) -ForegroundColor Yellow }
        }
    }
    Write-Info ('복원 대상 세트: ' + $stamp)
    $files = @($sets[$stamp] | Sort-Object Name)
    foreach ($f in $files) { Write-Host ('  ' + $f.FullName) }
    Write-Warn 'reg import 는 값을 덮어쓰는 병합입니다. 백업 이후 새로 추가된 값은 삭제되지 않습니다.'
    if (-not (Read-YesNo ('위 {0}개 파일을 한 번에 복원할까요?' -f $files.Count))) {
        Write-Info '복원을 취소했습니다. 변경된 것은 없습니다.'
        return 0
    }
    $fail = 0
    foreach ($f in $files) {
        & reg.exe import $f.FullName 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { $script:RebootAdvised = $true; Write-Ok ('복원: ' + $f.Name) }
        else { Write-Bad ('복원 실패: ' + $f.Name); $fail++ }
    }
    [void](Invoke-Diagnosis '복원 후 진단')
    Invoke-RebootAdvice -Failed $false
    if ($fail -gt 0) { return 1 }
    return 0
}

function Get-ScStartArg([string]$StartMode) {
    switch ($StartMode) {
        'Auto'   { return 'auto' }
        'Manual' { return 'demand' }
        'System' { return 'system' }
        'Boot'   { return 'boot' }
        default  { return 'demand' }
    }
}

function Test-NeedStartTypeFix($Target, $Info) {
    # 변경 조건: (1) 사용 안 함  (2) 핵심 서비스가 수동 시작이면서 중지 상태
    if ($Info.StartMode -eq 'Disabled') { return $true }
    if ($Target.Core -and $Info.StartMode -eq 'Manual' -and $Info.State -ne 'Running') { return $true }
    return $false
}

function Show-RepairPlan {
    Write-Section '복구 1단계 변경 예정 목록 (미리보기)'
    $n = 0
    foreach ($t in $Targets) {
        if ($t.Name -ieq 'rpcss') { continue }
        $info = Get-SvcInfo $t.Name
        if (-not $info) { continue }
        if (Test-NeedStartTypeFix $t $info) {
            $n++
            Write-Host ('  - 시작 유형 변경: {0}  {1} -> {2}' -f $t.Name, $info.StartMode, $t.Expected)
        }
    }
    foreach ($t in $Targets) {
        $info = Get-SvcInfo $t.Name
        if (-not $info) { continue }
        if ($info.State -ne 'Running') {
            $n++
            Write-Host ('  - 서비스 시작: {0}  (현재 {1})' -f $t.Name, $info.State)
        }
    }
    if ($n -eq 0) {
        Write-Info '시작 유형 변경이나 서비스 시작 대상이 없습니다. (이미 모두 정상 실행 중)'
    } else {
        Write-Host '  - 변경 전에 레지스트리 백업(.reg)을 만듭니다. (백업은 최근 3개와 가장 처음 세트만 남음)'
    }
    Write-Info '1단계로 Wcmsvc 가 정상 실행되면 거기서 끝납니다. 2단계(의존 목록), 3단계(DISM/SFC)는 필요할 때 따로 묻습니다.'
}

function Repair-StartTypes {
    foreach ($t in $Targets) {
        if ($t.Name -ieq 'rpcss') { continue }
        $info = Get-SvcInfo $t.Name
        if (-not $info) { continue }
        if (-not (Test-NeedStartTypeFix $t $info)) {
            Write-Ok ('{0}: 변경 불필요 ({1})' -f $t.Name, $info.StartMode)
            continue
        }
        $arg = Get-ScStartArg $t.Expected
        & sc.exe config $t.Name start= $arg | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $script:RebootAdvised = $true
            Write-Ok ('{0}: {1} -> {2}' -f $t.Name, $info.StartMode, $t.Expected)
        } else {
            $code = $LASTEXITCODE
            Write-Bad ('{0}: sc config 실패 (코드 {1}: {2})' -f $t.Name, $code, ([ComponentModel.Win32Exception]$code).Message)
        }
    }
}

function Repair-WcmDependency {
    $dep = @(Get-DependOn 'Wcmsvc')
    if (Test-SameSet $WcmDefaultDepends $dep) {
        Write-Ok ('이미 기본값입니다: ' + ($dep -join ', '))
        return
    }
    Write-Warn ('현재 의존 목록: ' + ($dep -join ', '))
    & sc.exe config Wcmsvc depend= ($WcmDefaultDepends -join '/') | Out-Null
    if ($LASTEXITCODE -eq 0) {
        $script:RebootAdvised = $true
        Write-Ok ('Wcmsvc 의존 목록을 [{0}] 로 설정했습니다. (백업 .reg 로 되돌릴 수 있음)' -f ($WcmDefaultDepends -join ', '))
    } else {
        $code = $LASTEXITCODE
        Write-Bad ('depend 설정 실패 (코드 {0}: {1})' -f $code, ([ComponentModel.Win32Exception]$code).Message)
    }
}

function Start-OneService([string]$Name) {
    $info = Get-SvcInfo $Name
    if (-not $info) {
        Write-Info ('{0}: 존재하지 않아 건너뜀' -f $Name)
        return $true
    }
    if ($info.State -eq 'Running') {
        Write-Ok ('{0}: 이미 실행 중' -f $Name)
        return $true
    }
    if ($info.StartMode -eq 'Disabled') {
        Write-Bad ('{0}: 사용 안 함 상태라 시작할 수 없음' -f $Name)
        return $false
    }
    & sc.exe start $Name | Out-Null
    $code = $LASTEXITCODE
    if ($code -ne 0 -and $code -ne 1056) {
        Write-Bad ('{0}: 시작 실패 (코드 {1}: {2})' -f $Name, $code, ([ComponentModel.Win32Exception]$code).Message)
        return $false
    }
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Seconds 1
        $now = Get-SvcInfo $Name
        if ($now -and $now.State -eq 'Running') {
            Write-Ok ('{0}: 시작됨' -f $Name)
            return $true
        }
    }
    Write-Bad ('{0}: 20초 내에 Running 상태가 되지 않음' -f $Name)
    return $false
}

function Start-Chain {
    Write-Info '의존 순서대로 서비스를 시작합니다.'
    foreach ($t in $Targets) {
        if (-not (Start-OneService $t.Name)) {
            if ($t.Name -ieq 'nsiproxy' -or $t.Name -ieq 'nsi' -or $t.Name -ieq 'rpcss') {
                Write-Warn ('{0} 실패 -> 이후 서비스 시작을 중단합니다.' -f $t.Name)
                break
            }
        }
    }
}

function Read-SharedText([string]$Path) {
    # 다른 프로세스가 쓰는 중인 파일의 마지막 8KB 를 읽음 (SFC 의 UTF-16 출력도 처리)
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $len = [int][Math]::Min($fs.Length, 8192)
        if ($len -le 0) { return '' }
        $start = [long]($fs.Length - $len)
        [void]$fs.Seek($start, [System.IO.SeekOrigin]::Begin)
        $buf = New-Object byte[] $len
        $n = $fs.Read($buf, 0, $len)
        if ($n -le 0) { return '' }
        if ($buf -contains 0) {
            $off = 0
            if (($start % 2) -eq 1) { $off = 1 }
            return [System.Text.Encoding]::Unicode.GetString($buf, $off, ($n - $off))
        }
        return [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
    } catch {
        return ''
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

function Format-Span([double]$Seconds) {
    $sec = [int][Math]::Max(0, $Seconds)
    return [timespan]::FromSeconds($sec).ToString('hh\:mm\:ss')
}

function Invoke-ProgressProcess([string]$Label, [string]$Exe, [string]$Arguments) {
    # 외부 명령을 숨김 실행하고, 진행률/경과/남은 시간/정체 시간을 한 줄에서 갱신해서 보여줌.
    # S 키를 5초 안에 두 번 누르면 이 작업만 중단.
    $result = [pscustomobject]@{ ExitCode = -1; Skipped = $false }
    $outFile = Join-Path $env:TEMP ('wcm_{0}.tmp' -f [guid]::NewGuid().ToString('N'))
    $cbs = Join-Path $env:SystemRoot 'Logs\CBS\CBS.log'
    $proc = $null
    try {
        $proc = Start-Process -FilePath $Exe -ArgumentList $Arguments -WindowStyle Hidden -RedirectStandardOutput $outFile -PassThru
        $null = $proc.Handle
    } catch {
        Write-Bad ('{0}: 실행 실패 - {1}' -f $Label, $_.Exception.Message)
        return $result
    }

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $pct = -1.0
    $lastChange = 0.0
    $warn10 = $false
    $warn45 = $false
    $armedAt = -100.0
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    $width = 100
    try { $width = $Host.UI.RawUI.WindowSize.Width - 1 } catch { }
    if ($width -lt 60) { $width = 100 }
    $cr = [string][char]13

    while (-not $proc.HasExited) {
        Start-Sleep -Milliseconds 1000
        $elapsed = $sw.Elapsed.TotalSeconds

        # 진행률(%) : 출력의 마지막 퍼센트 값
        $text = Read-SharedText $outFile
        $m = [regex]::Matches($text, '(\d{1,3}(?:\.\d)?)\s*%')
        if ($m.Count -gt 0) {
            $v = [double]::Parse($m[$m.Count - 1].Groups[1].Value, $inv)
            if ($v -ne $pct) { $pct = $v; $lastChange = $elapsed }
        }
        $stall = $elapsed - $lastChange

        # 표시 문자열
        if ($pct -ge 0) { $pctText = ('{0,5:N1}%' -f $pct) } else { $pctText = ' --.-%' }
        if ($pct -ge 5 -and $elapsed -ge 30) {
            $remainText = '남은 ~' + (Format-Span ($elapsed * (100 - $pct) / $pct))
        } else {
            $remainText = '남은 시간 계산 중'
        }
        $stallText = ''
        if ($stall -ge 30) { $stallText = ' | 변화없음 ' + (Format-Span $stall) }
        $logText = ''
        try {
            $age = ((Get-Date) - (Get-Item -LiteralPath $cbs -ErrorAction Stop).LastWriteTime).TotalSeconds
            if ($age -lt 3600) { $logText = (' | CBS로그 {0}초 전' -f [int]$age) } else { $logText = ' | CBS로그 갱신 없음' }
        } catch { }
        $line = ('[{0}] {1} | 경과 {2} | {3}{4}{5} | 중단: S,S' -f $Label, $pctText, (Format-Span $elapsed), $remainText, $stallText, $logText)
        if ($line.Length -gt $width) { $line = $line.Substring(0, $width) }
        Write-Host ($cr + $line.PadRight($width)) -NoNewline

        # 정체 안내 (한 번씩만)
        if ($stall -ge 600 -and -not $warn10) {
            $warn10 = $true
            Write-Host ''
            Write-Warn '10분째 진행률 변화가 없습니다. DISM 은 62.3% 등 특정 구간에서 오래 멈춘 것처럼 보이는 경우가 흔합니다.'
            Write-Warn "'CBS로그 N초 전' 이 계속 갱신되면 작업 중이니 기다리세요."
        }
        if ($stall -ge 2700 -and -not $warn45) {
            $warn45 = $true
            Write-Host ''
            Write-Warn '45분째 변화가 없습니다. 로그도 갱신되지 않고 디스크 활동도 없으면 멈춘 것일 수 있습니다.'
            Write-Warn 'S 키를 두 번 눌러 이 작업을 중단하고, 재부팅 후 다시 시도하세요. (네트워크가 불안정하면 DISM 이 Windows Update 에서 파일을 받느라 지연될 수 있습니다)'
        }

        # 중단 키: 5초 안에 S 두 번
        try {
            if ([Console]::KeyAvailable) {
                $k = [Console]::ReadKey($true)
                if ($k.Key -eq 'S') {
                    if (($elapsed - $armedAt) -le 5) {
                        Write-Host ''
                        Write-Warn ('{0}: 사용자가 중단했습니다.' -f $Label)
                        & taskkill.exe /PID $proc.Id /T /F 2>&1 | Out-Null
                        $result.Skipped = $true
                        break
                    }
                    $armedAt = $elapsed
                    Write-Host ''
                    Write-Warn '중단하려면 5초 안에 S 를 한 번 더 누르세요.'
                }
            }
        } catch { }
    }

    Write-Host ''
    try { $proc.WaitForExit(15000) | Out-Null } catch { }
    try { if ($proc.HasExited) { $result.ExitCode = $proc.ExitCode } } catch { }
    Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue
    Write-Info ('{0}: 종료 (경과 {1}, 종료 코드 {2}{3})' -f $Label, (Format-Span $sw.Elapsed.TotalSeconds), $result.ExitCode, $(if ($result.Skipped) { ', 중단됨' } else { '' }))
    return $result
}

function Invoke-SystemRepair {
    $script:RebootAdvised = $true
    Write-Info '참고: DISM RestoreHealth 는 기본적으로 Windows Update 에서 원본 파일을 받으므로, 네트워크가 불안정하면 오래 걸리거나 실패할 수 있습니다.'
    Write-Info '진행 상황을 직접 보려면 다른 창에서: Get-Content C:\Windows\Logs\CBS\CBS.log -Tail 10 -Wait'
    $sys32 = Join-Path $env:SystemRoot 'System32'
    $r1 = Invoke-ProgressProcess -Label 'DISM 구성 요소 저장소 복구 1/2' -Exe (Join-Path $sys32 'dism.exe') -Arguments '/Online /Cleanup-Image /RestoreHealth'
    if ($r1.Skipped -or $r1.ExitCode -ne 0) {
        Write-Warn 'DISM 이 정상 완료되지 않았지만 SFC 검사는 계속 진행합니다.'
    }
    $r2 = Invoke-ProgressProcess -Label 'SFC 시스템 파일 검사/복구 2/2' -Exe (Join-Path $sys32 'sfc.exe') -Arguments '/scannow'
    if ($r2.Skipped -or $r2.ExitCode -ne 0) {
        Write-Warn 'SFC 종료 코드가 0 이 아닙니다. 상세 내용은 C:\Windows\Logs\CBS\CBS.log 를 확인하세요.'
    }
}

function Show-Comparison($Before, $After) {
    Write-Section '복구 전/후 비교'
    $keys = @($Targets | ForEach-Object { $_.Name }) + @('Wcmsvc.DependOn')
    $rows = foreach ($k in $keys) {
        $b = $Before[$k]; $a = $After[$k]
        [pscustomobject]@{
            Item    = $k
            Before  = $b
            After   = $a
            Changed = $(if ($b -ne $a) { '*' } else { '' })
        }
    }
    Write-Indented (($rows | Format-Table -AutoSize | Out-String).Trim())
}

function Test-WcmRunning {
    $w = Get-SvcInfo 'Wcmsvc'
    return [bool]($w -and $w.State -eq 'Running')
}

function Invoke-Repair([string]$WorkDir, [string]$Stamp) {
    Backup-ServiceKeys -Dir $WorkDir -Stamp $Stamp

    # ---- 1단계: 서비스 시작 유형/상태만 조정 (가장 가벼운 조치)
    Write-Section '복구 1단계) 서비스 시작 유형 복구 + 서비스 시작'
    Repair-StartTypes
    Start-Chain
    if (Test-WcmRunning) {
        Write-Ok '1단계만으로 Wcmsvc 가 정상 실행되어 이후 단계(의존 목록, DISM/SFC)는 건너뜁니다.'
        return
    }
    Write-Warn '1단계로 해결되지 않았습니다. 다음 단계로 진행합니다.'

    # ---- 2단계: Wcmsvc 의존 목록 복원
    Write-Section '복구 2단계) Wcmsvc 의존 목록 복원'
    if (Test-SameSet $WcmDefaultDepends @(Get-DependOn 'Wcmsvc')) {
        Write-Info '의존 목록이 이미 기본값이라 건너뜁니다.'
    } else {
        Write-Warn ('현재 의존 목록: ' + ((Get-DependOn 'Wcmsvc') -join ', '))
        $go = Read-YesNo 'Wcmsvc 의존 목록을 기본값(RpcSs, NSI)으로 복원할까요? (백업은 이미 생성됨)'
        if ($go) {
            Repair-WcmDependency
            Start-Chain
            if (Test-WcmRunning) {
                Write-Ok '2단계에서 Wcmsvc 가 정상 실행되어 DISM/SFC 는 건너뜁니다.'
                return
            }
            Write-Warn '2단계로도 해결되지 않았습니다.'
        } else {
            Write-Info '2단계를 건너뜁니다.'
        }
    }

    # ---- 3단계: 시스템 파일 복구
    Write-Section '복구 3단계) 시스템 파일 복구 (DISM + SFC) - 오래 걸릴 수 있습니다'
    Write-Info '진행 중에는 진행률(%), 경과/남은 시간, 정체 시간, CBS 로그 갱신 여부가 한 줄로 표시됩니다.'
    $go = Read-YesNo 'DISM/SFC 시스템 파일 복구를 실행할까요? (10~30분 이상 소요될 수 있음)'
    if ($go) {
        Invoke-SystemRepair
        Write-Info '시스템 파일 복구 후 서비스를 다시 시작합니다.'
        Start-Chain
    } else {
        Write-Info '3단계를 건너뜁니다.'
    }
}

# ================================================================ 작업 실행
function Invoke-Action([string]$Mode, [bool]$IsAdmin) {
    # 한 번의 작업(진단/복구/복원)을 수행하고 종료 코드를 반환
    $script:RebootAdvised = $false
    $script:EventSince = Get-BootTime

    if ($Mode -eq 'Restore') {
        return (Invoke-Restore -IsAdmin $IsAdmin)
    }

    $stamp = Get-Date -Format 'yyyyMMdd_HHmmss'
    $exitCode = 0
    try {
        $os = $null
        try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } catch { }
        if ($os) { Write-Info ('OS: {0} (빌드 {1})' -f $os.Caption, $os.BuildNumber) }
        Write-Info ('모드: {0}   관리자: {1}' -f $Mode, $IsAdmin)

        $beforeSnap = Get-Snapshot
        $diag = Invoke-Diagnosis '진단'
        $abnormal = ($diag.Problems.Count -gt 0)
        $askedReboot = $false

        # 재부팅 대기 중이면 복구 전에 먼저 재부팅을 제안 (재부팅만으로 해결되는 경우가 있음)
        if ($diag.PendingReboot.Count -gt 0 -and ($abnormal -or $Mode -eq 'Repair')) {
            Write-Host ''
            Write-Warn '재부팅 대기 상태입니다. 재부팅하면 서비스 문제가 해결되거나, DISM/SFC 가 더 안정적으로 동작할 수 있습니다.'
            $askedReboot = $true
            if (Read-YesNo '복구 전에 먼저 재부팅할까요? (재부팅 후 이 스크립트를 다시 실행하세요)') {
                [void](Request-Reboot)
                return 0
            }
            Write-Info '재부팅 없이 계속 진행합니다.'
        }

        $doRepair = $false

        if ($Mode -eq 'Repair') {
            Show-RepairPlan
            Write-Host ''
            $doRepair = Read-YesNo '위 변경을 진행할까요?'
            if (-not $doRepair) { Write-Info '복구를 취소했습니다. 변경된 것은 없습니다.' }
        } elseif (-not $abnormal) {
            Write-Host ''
            Write-Ok '진단 결과 정상입니다. 복구가 필요하지 않습니다.'
        } else {
            Write-Host ''
            Write-Warn '복구가 필요한 문제가 발견되었습니다.'
            Show-RepairPlan
            Write-Host ''
            $doRepair = Read-YesNo '복구를 진행할까요? (서비스 설정부터 단계적으로 시도합니다)'
            if (-not $doRepair) {
                Write-Info '복구를 취소했습니다. 변경된 것은 없습니다.'
            }
        }

        if ($doRepair) {
            if (-not $IsAdmin) {
                Write-Bad '관리자 권한이 없어 복구할 수 없습니다. 관리자 터미널에서 다시 실행하세요.'
                $exitCode = 3
            } else {
                $workDir = $env:TEMP
                try { $workDir = Get-WorkDir } catch { }
                $repairStart = Get-Date
                Invoke-Repair -WorkDir $workDir -Stamp $stamp
                $afterSnap = Get-Snapshot
                Show-Comparison -Before $beforeSnap -After $afterSnap
                $script:EventSince = $repairStart     # 재진단에서는 복구 이후 이벤트만 집계
                $after = Invoke-Diagnosis '재진단'
                Write-Section '최종 결과'
                $failed = $false
                if ($after.WcmRunning -and $after.Problems.Count -eq 0) {
                    Write-Ok '복구 성공: Wcmsvc 실행 중이며 복구가 필요한 문제가 없습니다.'
                } elseif ($after.WcmRunning) {
                    Write-Warn 'Wcmsvc 는 실행 중이지만 위 "판정"에 남은 문제가 있습니다.'
                } else {
                    Write-Bad 'Wcmsvc 가 여전히 실행되지 않습니다.'
                    Write-Info '재부팅 후 다시 실행하고, 3단계(DISM/SFC)를 건너뛰었다면 실행해 보세요. 위 이벤트 내용도 확인하세요.'
                    $exitCode = 1
                    $failed = $true
                }
                Invoke-RebootAdvice -Failed $failed
            }
        } else {
            if ($abnormal) { $exitCode = 1 }
            if ($diag.PendingReboot.Count -gt 0 -and -not $askedReboot) { Invoke-RebootAdvice -Failed $false }
        }
    } catch {
        Write-Bad ('예기치 않은 오류: ' + $_.Exception.Message)
        Write-Info ($_.ScriptStackTrace)
        $exitCode = 9
    }
    return $exitCode
}

# ================================================================ 메인
function Invoke-Main {
    $isAdmin = Test-IsAdmin

    # --- 권한 상승
    if (-not $isAdmin) {
        if ([string]::IsNullOrEmpty($PSCommandPath)) {
            Write-Bad '스크립트를 파일로 저장해서 실행하거나 관리자 PowerShell 에서 실행하세요.'
            return 2
        }
        Write-Host '관리자 권한이 필요합니다. 권한 상승 창을 엽니다 (UAC 에서 "예" 선택)...' -ForegroundColor Yellow
        $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath))
        try {
            $exe = (Get-Process -Id $PID).Path
            Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs | Out-Null
            $script:SkipWait = $true
            return 0
        } catch {
            Write-Bad ('권한 상승이 취소되었거나 실패했습니다: ' + $_.Exception.Message)
            return 3
        }
    }

    # --- 실행할 때마다 최근 N개와 가장 처음 백업 세트만 남김
    Remove-OldBackupSets -Dir (Get-BackupDirPath)

    # --- 메뉴 반복: 작업이 끝나면 Enter 로 메뉴로 돌아감 (0 = 종료)
    $last = 0
    while ($true) {
        $choice = Show-Menu
        if ($choice -eq '0') {
            Write-Info '종료합니다.'
            break
        }
        $mode = 'Interactive'
        if ($choice -eq '2') { $mode = 'Repair' }
        elseif ($choice -eq '3') { $mode = 'Restore' }

        $r = @(Invoke-Action -Mode $mode -IsAdmin $isAdmin)
        $last = [int]$r[-1]

        if ($script:ExitRequested) { break }
        Write-Host ''
        try { Read-Host '메뉴로 돌아가려면 Enter 키를 누르세요' | Out-Null } catch { break }
    }
    return $last
}

$script:SkipWait = $false
$script:RebootAdvised = $false
$script:ExitRequested = $false
$script:EventSince = (Get-Date).AddDays(-7)
$rc = 0
try {
    $res = @(Invoke-Main)
    $rc = [int]$res[-1]
} catch {
    Write-Host ('치명적 오류: ' + $_.Exception.Message) -ForegroundColor Red
    $rc = 9
} finally {
    if (-not $script:SkipWait) {
        Write-Host ''
        try { Read-Host '완료되었습니다. Enter 키를 누르면 종료합니다' | Out-Null } catch { }
    }
}
exit $rc
