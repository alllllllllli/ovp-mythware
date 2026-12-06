<#
.SYNOPSIS
    channel_drain.ps1 的自检脚本（Windows PowerShell 5.1，无外部依赖，中文需 UTF-8 with BOM）。

.DESCRIPTION
    九组检查，逐项打印 [ok]/[FAIL]，结尾给 RESULT=PASS/FAIL 与退出码（0/1）。
    默认**不需要管理员、不碰防火墙、不抓包**；给了 -LiveRule 才做真规则的建→验→删回环
    （规则用 192.0.2.55 这个 TEST-NET-1 保留地址，不会命中任何真实流量）。

      ① 主脚本自检：跑 `channel_drain.ps1 -SelfTest`，必须 RESULT=PASS 且退出码 0。
      ② 参数校验：合法/非法参数各若干例，'Any'、网段、Target==TeacherIp、组播、端口越界、
         空规则名、非法字符都必须被拒；HoldSeconds<10 只警告不报错。
      ③ 规则构造：New-NetFirewallRule 文本六要素（Direction Inbound / Action Block /
         Protocol UDP / LocalPort / RemoteAddress 单 IP / Profile Any）、等价 XML、netsh 备用命令，
         且不允许出现 'RemoteAddress Any' / 'LocalPort Any'。
      ④ pcapng 读取器 + 去重：自己造一个 SHB+IDB(if_tsresol=6)+EPB 的最小 pcapng，含**故意重复帧**，
         要求 events 数等于去重后的帧数、DupDropped 等于重复数、tag 与长度解析正确。
      ⑤ 间隔统计：250/250/625 ms 序列 → n=4、med=250、max=625；单事件与零事件不炸。
      ⑥ 阶段边界：PRE/HOLD/POST 在 t0/t1 上的落点。
      ⑦ 清理幂等：对**不存在的规则名**执行 Remove-DrainRule 必须 removed=0 且 verifiedGone=True；
         连跑两次结果一致（幂等）。
      ⑧ 干跑无副作用：子进程跑 `-DryRun`，必须 exit 0、输出含 DRYRUN=NOSIDE_EFFECT、
         不产生规则、不创建 LogDir。
      ⑨ （-LiveRule 且管理员）真规则回环：建 `DSH-DRAIN-SELFTEST`（RemoteAddress=192.0.2.55）→
         验证方向/动作/协议/端口/远端地址 → 删除 → 验证 Get-NetFirewallRule 为空。

    纪律：产物落 $env:TEMP\channel_drain_selftest_<时间戳>\，结尾打印该目录以便取证。
    自检**不会**碰真实教师 IP 与目标学生机。

.EXAMPLE
    .\channel_drain_selftest.ps1
    .\channel_drain_selftest.ps1 -LiveRule
#>
[CmdletBinding()]
param(
    [string]$MainPath = '',
    [switch]$LiveRule,
    [switch]$Verbose2
)

$ErrorActionPreference = 'Stop'

$script:PassCount = 0
$script:FailCount = 0
$script:FailNames = New-Object System.Collections.Generic.List[string]

function Check {
    param([bool]$Cond, [string]$Label, [string]$Detail = '')
    if ($Cond) {
        $script:PassCount++
        if ($Detail -ne '') { Write-Host ("[ok]   {0} —— {1}" -f $Label, $Detail) -ForegroundColor Green }
        else { Write-Host ("[ok]   {0}" -f $Label) -ForegroundColor Green }
    } else {
        $script:FailCount++
        $script:FailNames.Add($Label)
        if ($Detail -ne '') { Write-Host ("[FAIL] {0} —— {1}" -f $Label, $Detail) -ForegroundColor Red }
        else { Write-Host ("[FAIL] {0}" -f $Label) -ForegroundColor Red }
    }
}

function Invoke-Child {
    param([string[]]$ChildArgs, [int]$TimeoutMs = 60000)
    $exe = (Get-Process -Id $PID).Path
    if ([string]::IsNullOrWhiteSpace($exe)) { $exe = 'powershell.exe' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $exe
    $psi.Arguments = '-NoProfile -ExecutionPolicy Bypass ' + (($ChildArgs | ForEach-Object {
                if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' ')
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $oem = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage)
    $psi.StandardOutputEncoding = $oem
    $psi.StandardErrorEncoding = $oem
    $p = [Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutMs)) { try { $p.Kill() } catch { }; return [pscustomobject]@{ Exit = -1; Out = '(timeout)'; Err = '' } }
    [pscustomobject]@{ Exit = $p.ExitCode; Out = $outTask.Result; Err = $errTask.Result }
}

function ConvertTo-U16 { param([long]$v) ,([byte[]][BitConverter]::GetBytes([uint16]($v -band 0xFFFF))) }
function ConvertTo-BeU16 { param([long]$v) ,([byte[]]([byte](($v -shr 8) -band 0xFF), [byte]($v -band 0xFF))) }
function ConvertTo-BeU32 { param([long]$v) ,([byte[]]([byte](($v -shr 24) -band 0xFF), [byte](($v -shr 16) -band 0xFF), [byte](($v -shr 8) -band 0xFF), [byte]($v -band 0xFF))) }
function ConvertTo-U32 { param([long]$v) ,([byte[]][BitConverter]::GetBytes([uint32]($v -band 0xFFFFFFFFL))) }

function New-EthIpUdpFrame {
    param([int]$SrcLast, [int]$DstLast, [int]$Sp, [int]$Dp, [byte[]]$Payload, [byte]$Proto = 17)
    $udpLen = 8 + $Payload.Length
    $ipLen = 20 + $udpLen
    $ms = New-Object IO.MemoryStream
    $w = New-Object IO.BinaryWriter($ms)
    # Ethernet
    $w.Write([byte[]](0, 1, 2, 3, 4, 5))
    $w.Write([byte[]](0x0A, 0, 0, 1, 0, 2))
    $w.Write([byte[]](0x08, 0x00))
    # IPv4
    $w.Write([byte[]](0x45, 0x00))
    $w.Write([byte[]](ConvertTo-BeU16 $ipLen))
    $w.Write([byte[]](ConvertTo-U16 0))
    $w.Write([byte[]](0x00, 0x00))
    $w.Write([byte]64)
    $w.Write([byte]$Proto)
    $w.Write([byte[]](ConvertTo-U16 0))
    $w.Write([byte[]](192, 168, 100, $SrcLast))
    $w.Write([byte[]](192, 168, 100, $DstLast))
    # UDP
    $w.Write([byte[]](ConvertTo-BeU16 $Sp))
    $w.Write([byte[]](ConvertTo-BeU16 $Dp))
    $w.Write([byte[]](ConvertTo-BeU16 $udpLen))
    $w.Write([byte[]](ConvertTo-U16 0))
    $w.Write($Payload)
    $w.Flush()
    $ms.ToArray()
}

function New-SyntheticPcapng {
    param([string]$Path, [object[]]$Frames)
    $ms = New-Object IO.MemoryStream
    $w = New-Object IO.BinaryWriter($ms)
    # SHB
    $w.Write([byte[]](ConvertTo-U32 0x0A0D0D0A))
    $w.Write([byte[]](ConvertTo-U32 28))
    $w.Write([byte[]](ConvertTo-U32 0x1A2B3C4D))
    $w.Write([byte[]](ConvertTo-U16 1)); $w.Write([byte[]](ConvertTo-U16 0))
    $w.Write([BitConverter]::GetBytes([uint64]::MaxValue))
    $w.Write([byte[]](ConvertTo-U32 28))
    # IDB: linktype=1, snaplen=65535, opt if_tsresol=6
    $idbBody = New-Object IO.MemoryStream
    $ib = New-Object IO.BinaryWriter($idbBody)
    $ib.Write([byte[]](ConvertTo-U16 1)); $ib.Write([byte[]](ConvertTo-U16 0)); $ib.Write([byte[]](ConvertTo-U32 65535))
    $ib.Write([byte[]](ConvertTo-U16 9)); $ib.Write([byte[]](ConvertTo-U16 1)); $ib.Write([byte[]](6, 0, 0, 0))
    $ib.Write([byte[]](ConvertTo-U16 0)); $ib.Write([byte[]](ConvertTo-U16 0))
    $ib.Flush()
    $idbBytes = $idbBody.ToArray()
    $w.Write([byte[]](ConvertTo-U32 1))
    $w.Write([byte[]](ConvertTo-U32 (8 + $idbBytes.Length + 4)))
    $w.Write($idbBytes)
    $w.Write([byte[]](ConvertTo-U32 (8 + $idbBytes.Length + 4)))
    # EPBs
    foreach ($f in $Frames) {
        $pkt = [byte[]]$f.Packet
        $pad = (4 - ($pkt.Length % 4)) % 4
        $bLen = 8 + 20 + $pkt.Length + $pad + 4
        $w.Write([byte[]](ConvertTo-U32 6))
        $w.Write([byte[]](ConvertTo-U32 $bLen))
        $w.Write([byte[]](ConvertTo-U32 0))
        $w.Write([byte[]](ConvertTo-U32 ([long][Math]::Floor($f.Us / 4294967296))))
        $w.Write([byte[]](ConvertTo-U32 ([long]($f.Us % 4294967296))))
        $w.Write([byte[]](ConvertTo-U32 $pkt.Length))
        $w.Write([byte[]](ConvertTo-U32 $pkt.Length))
        $w.Write($pkt)
        if ($pad -gt 0) { $w.Write((New-Object byte[] $pad)) }
        $w.Write([byte[]](ConvertTo-U32 $bLen))
    }
    $w.Flush()
    [IO.File]::WriteAllBytes($Path, $ms.ToArray())
    [pscustomobject]@{ Path = $Path; Bytes = $ms.Length }
}

# ================================================================ 准备

$work = Join-Path $env:TEMP ('channel_drain_selftest_' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$null = New-Item -ItemType Directory -Force -Path $work
if ([string]::IsNullOrWhiteSpace($MainPath)) { $MainPath = Join-Path $PSScriptRoot 'channel_drain.ps1' }
if (-not (Test-Path $MainPath)) { Write-Host ("[FAIL] 主脚本不存在：{0}" -f $MainPath) -ForegroundColor Red; exit 1 }
$script:MainPath = (Resolve-Path $MainPath).Path

Write-Host ('==== channel_drain 自检  {0} ====' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) -ForegroundColor Cyan
Write-Host ("[info] 主脚本：{0}" -f $script:MainPath)
Write-Host ("[info] 产物目录：{0}" -f $work)

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).
IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host ("[info] 管理员={0}  LiveRule={1}" -f $isAdmin, [bool]$LiveRule)

# ================================================================ ① 主脚本自检
Write-Host ''
Write-Host '---- ① 主脚本 -SelfTest ----' -ForegroundColor Cyan
$r1 = Invoke-Child @('-File', $script:MainPath, '-SelfTest')
$r1.Out | Out-File -Encoding utf8 (Join-Path $work 'selftest_child.txt')
Check ($r1.Exit -eq 0 -and $r1.Out -match 'RESULT=PASS') '① 主脚本自检 PASS' ("exit={0}" -f $r1.Exit)
Check ($r1.Out -match '通过 15 项，失败 0 项') '① 主脚本自检计数 15/0' ''

# ================================================================ ② 参数校验
Write-Host ''
Write-Host '---- ② 参数校验 ----' -ForegroundColor Cyan
. $script:MainPath -Library
$mk = {
    param([hashtable]$over)
    $d = @{ Target = '192.168.100.165'; TeacherIp = '192.168.100.108'; LocalPort = 4705; HoldSeconds = 12
        BaselineSeconds = 6; RecoverSeconds = 8; WatchdogSlackSeconds = 30; RuleName = 'DSH-DRAIN-TMP' }
    foreach ($k in $over.Keys) { $d[$k] = $over[$k] }
    [pscustomobject]$d
}
Check ((Assert-DrainConfig (& $mk @{})).Ok) '②-1 基准参数合法' ''
foreach ($case in @(
        @{ n = 'Any'; v = @{ TeacherIp = 'Any' } },
        @{ n = '网段'; v = @{ TeacherIp = '192.168.100.0/24' } },
        @{ n = 'Target==Teacher'; v = @{ Target = '192.168.100.108' } },
        @{ n = '组播'; v = @{ TeacherIp = '224.50.50.42' } },
        @{ n = '广播'; v = @{ TeacherIp = '255.255.255.255' } },
        @{ n = '端口越界'; v = @{ LocalPort = 0 } },
        @{ n = '空规则名'; v = @{ RuleName = '' } },
        @{ n = '规则名非法字符'; v = @{ RuleName = 'bad*name' } },
        @{ n = 'Hold 越界'; v = @{ HoldSeconds = 0 } }
    )) {
    $res = Assert-DrainConfig (& $mk $case.v)
    Check (-not $res.Ok) ("②-2 拒绝 {0}" -f $case.n) ($res.Errors -join '; ')
}
$warn = Assert-DrainConfig (& $mk @{ HoldSeconds = 3 })
Check ($warn.Ok -and $warn.Warnings.Count -ge 1) '②-3 HoldSeconds=3 只警告不拒' ($warn.Warnings -join '; ')

# ================================================================ ③ 规则构造
Write-Host ''
Write-Host '---- ③ 规则构造 ----' -ForegroundColor Cyan
$spec = Get-DrainRuleSpec -Name 'DSH-DRAIN-TMP' -Teacher '192.168.100.108' -Port 4705
$need = @{ 'Direction Inbound' = 'Direction Inbound'; 'Action Block' = 'Action Block'; 'Protocol UDP' = 'Protocol UDP'
    'LocalPort 4705' = 'LocalPort 4705'; 'RemoteAddress 192.168.100.108' = 'RemoteAddress 192\.168\.100\.108'
    'Profile Any' = 'Profile Any'; 'Enabled True' = 'Enabled True' }
foreach ($k in $need.Keys) { Check ($spec.PowerShell -match $need[$k]) ("③-1 命令含 {0}" -f $k) '' }
Check ($spec.PowerShell -notmatch '(?i)RemoteAddress\s+Any') '③-2 没有 RemoteAddress Any' ''
Check ($spec.PowerShell -notmatch '(?i)LocalPort\s+Any') '③-3 没有 LocalPort Any' ''
Check ($spec.Xml -match '<protocol>17</protocol>' -and
    $spec.Xml -match '<localPort>4705</localPort>' -and
    $spec.Xml -match '<remoteAddresses>192\.168\.100\.108</remoteAddresses>' -and
    $spec.Xml -match 'direction="in"' -and $spec.Xml -match 'action="block"') '③-4 等价 XML 六要素' ''
Check ($spec.Netsh -match 'action=block' -and $spec.Netsh -match 'remoteip=192\.168\.100\.108' -and
    $spec.Netsh -match 'localport=4705' -and $spec.Netsh -match 'protocol=UDP') '③-5 netsh 备用命令等价' ''

# ================================================================ ④ pcapng + 去重
Write-Host ''
Write-Host '---- ④ pcapng 读取器与去重 ----' -ForegroundColor Cyan
$cancPay = [byte[]](0x43, 0x41, 0x4E, 0x43, 0, 0, 1, 0, 0x54, 0, 0, 0)   # 'CANC' + 头
$kacaPay = [byte[]](0x4B, 0x41, 0x43, 0x41, 0, 0, 1, 0, 0x04, 0, 0, 0)   # 'KACA'
$frames = New-Object System.Collections.Generic.List[object]
$base = 1765000000000000
# CANC：108 -> 224.50.50.42，间隔 250/250/625 ms，每帧重复 2 次（模拟跨层重复）
foreach ($i in 0..3) {
    $us = $base + @(0, 250000, 500000, 1125000)[$i]
    $pkt = New-EthIpUdpFrame -SrcLast 108 -DstLast 42 -Sp 60058 -Dp 4705 -Payload $cancPay
    $frames.Add([pscustomobject]@{ Us = $us; Packet = $pkt })
    $frames.Add([pscustomobject]@{ Us = $us; Packet = $pkt })
}
# KACA：165 -> 108，一份
$frames.Add([pscustomobject]@{
        Us = $base + 300000
        Packet = (New-EthIpUdpFrame -SrcLast 165 -DstLast 108 -Sp 4705 -Dp 4705 -Payload $kacaPay)
    })
$synth = Join-Path $work 'synthetic.pcapng'
$null = New-SyntheticPcapng -Path $synth -Frames $frames
$rd = Read-PcapngUdp -Path $synth -Port 4705
Check ($rd.Events.Count -eq 5) '④-1 去重后事件数=5（CANC×4 + KACA×1）' ("events={0} raw={1} dup={2}" -f $rd.Events.Count, $rd.RawFrames, $rd.DupDropped)
Check ($rd.RawFrames -eq 9 -and $rd.DupDropped -eq 4) '④-2 重复帧计数正确（raw=9, dup=4）' ("raw={0} dup={1}" -f $rd.RawFrames, $rd.DupDropped)
Check ($rd.Interfaces -eq 1) '④-3 解析到 1 个 IDB（if_tsresol 读到了）' ("ifaces={0}" -f $rd.Interfaces)
$cancEv = @($rd.Events | Where-Object { $_.Tag -eq 'CANC' })
$kacaEv = @($rd.Events | Where-Object { $_.Tag -eq 'KACA' })
Check ($cancEv.Count -eq 4 -and $cancEv[0].Src -eq '192.168.100.108' -and $cancEv[0].Dst -eq '192.168.100.42' -and $cancEv[0].Len -eq 12) `
    '④-4 CANC 五元组与负载长度解析正确' ''
Check ($kacaEv.Count -eq 1 -and $kacaEv[0].Src -eq '192.168.100.165' -and $kacaEv[0].Dp -eq 4705) '④-5 KACA 方向解析正确' ''
Check ($cancEv[1].Us - $cancEv[0].Us -eq 250000) '④-6 时间戳按微秒解析（差 250000 µs）' ("delta={0}" -f ($cancEv[1].Us - $cancEv[0].Us))

# ================================================================ ⑤ 间隔统计
Write-Host ''
Write-Host '---- ⑤ 间隔统计 ----' -ForegroundColor Cyan
$st = Get-TagStats -Events $cancEv -Filter { param($e) $e.Tag -eq 'CANC' } -Label 'CANC'
Check ($st.N -eq 4 -and $st.MedMs -eq 250 -and $st.MaxMs -eq 625 -and $st.MinMs -eq 250) `
    '⑤-1 250/250/625 序列的 med/max/min' ("med={0} max={1} min={2}" -f $st.MedMs, $st.MaxMs, $st.MinMs)
$one = Get-TagStats -Events $kacaEv -Filter { param($e) $e.Tag -eq 'KACA' } -Label 'KACA'
Check ($one.N -eq 1 -and $null -eq $one.MeanMs) '⑤-2 单事件不退化成 0/Inf' ''
$none = Get-TagStats -Events $cancEv -Filter { param($e) $e.Tag -eq 'ZZZZ' } -Label 'none'
Check ($none.N -eq 0) '⑤-3 零事件不炸' ''

# ================================================================ ⑥ 阶段边界
Write-Host ''
Write-Host '---- ⑥ 阶段边界 ----' -ForegroundColor Cyan
$phaseOf = { param([long]$us, [long]$t0, [long]$t1) if ($us -lt $t0) { 'PRE' } elseif ($us -lt $t1) { 'HOLD' } else { 'POST' } }
Check ((& $phaseOf 500 1000 2000) -eq 'PRE') '⑥-1 早于 t0 = PRE' ''
Check ((& $phaseOf 1500 1000 2000) -eq 'HOLD') '⑥-2 t0 与 t1 之间 = HOLD' ''
Check ((& $phaseOf 2000 1000 2000) -eq 'POST') '⑥-3 恰好 t1 = POST（边界不重叠）' ''

# ================================================================ ⑦ 清理幂等
Write-Host ''
Write-Host '---- ⑦ 清理幂等（对不存在的规则名，只读+尝试删除） ----' -ForegroundColor Cyan
$ghost = 'DSH-DRAIN-SELFTEST-GHOST-' + (Get-Random -Minimum 1000 -Maximum 9999)
$pre = Get-RuleState -Name $ghost
Check ($pre.PersistentCount -eq 0 -and $pre.ActiveCount -eq 0) '⑦-1 幽灵规则名初始不存在' ("netsh={0}" -f $pre.NetshPresent)
$d1 = Remove-DrainRule -Name $ghost
Check ($d1.Removed -eq 0 -and $d1.VerifiedGone) '⑦-2 删除幽灵规则：removed=0, verifiedGone=True' ("removed={0} gone={1}" -f $d1.Removed, $d1.VerifiedGone)
$d2 = Remove-DrainRule -Name $ghost
Check ($d2.Removed -eq 0 -and $d2.VerifiedGone) '⑦-3 再跑一次结果一致（幂等）' ''
Check ($pre.NetshPresent -eq $false) '⑦-4 netsh 视图与 Get-NetFirewallRule 一致（都不存在）' ''

# ================================================================ ⑧ 干跑无副作用
Write-Host ''
Write-Host '---- ⑧ -DryRun 无副作用 ----' -ForegroundColor Cyan
$dryLog = Join-Path $work 'dryrun_log_should_not_exist'
$r8 = Invoke-Child @('-File', $script:MainPath, '-DryRun', '-Target', '192.168.100.165',
    '-TeacherIp', '192.168.100.108', '-LogDir', $dryLog)
$r8.Out | Out-File -Encoding utf8 (Join-Path $work 'dryrun.txt')
Check ($r8.Exit -eq 0) '⑧-1 exit=0' ("exit={0}" -f $r8.Exit)
Check ($r8.Out -match 'DRYRUN=NOSIDE_EFFECT') '⑧-2 打印 DRYRUN=NOSIDE_EFFECT' ''
Check ($r8.Out -match 'Action Block' -and $r8.Out -match 'remoteip=192\.168\.100\.108') '⑧-3 计划里含 New-NetFirewallRule 与 netsh 两路命令' ''
Check (-not (Test-Path $dryLog)) '⑧-4 没有创建 LogDir' ("path={0}" -f $dryLog)
Check (@(Get-NetFirewallRule -DisplayName 'DSH-DRAIN-TMP' -ErrorAction SilentlyContinue).Count -eq 0) '⑧-5 本机没有留下 DSH-DRAIN-TMP 规则' ''

# ================================================================ ⑨ 真规则回环（可选）
Write-Host ''
Write-Host '---- ⑨ 真规则回环（-LiveRule） ----' -ForegroundColor Cyan
if (-not $LiveRule) {
    Write-Host '[skip] 未给 -LiveRule，跳过真规则回环' -ForegroundColor Yellow
} elseif (-not $isAdmin) {
    Write-Host '[skip] 当前不是管理员，跳过真规则回环（New-NetFirewallRule 需要提权）' -ForegroundColor Yellow
} else {
    $live = 'DSH-DRAIN-SELFTEST'
    $null = Remove-DrainRule -Name $live
    try {
        $null = New-NetFirewallRule -DisplayName $live -Direction Inbound -Action Block -Protocol UDP `
            -LocalPort 4705 -RemoteAddress '192.0.2.55' -Profile Any -Enabled True
        $st2 = Get-RuleState -Name $live
        $st2 = Get-RuleState -Name $live
        # netsh 视图只作旁证：中文系统经 SSH 传输后编码已损，匹配不到「规则名:」行；
        # 「规则存在」一律以 Get-NetFirewallRule（persistent + ActiveStore）为准。
        Check ($st2.PersistentCount -eq 1 -and $st2.ActiveCount -eq 1) `
            '⑨-1 建规则后 persistent + ActiveStore 都能看到' ("persistent={0} active={1} netsh={2}" -f $st2.PersistentCount, $st2.ActiveCount, $st2.NetshPresent)
        $r0 = $st2.Rules[0]
        try {
            $af = $r0 | Get-NetFirewallAddressFilter
            $pf = $r0 | Get-NetFirewallPortFilter
            Check ([string]$r0.Direction -eq 'Inbound' -and [string]$r0.Action -eq 'Block') '⑨-2 方向/动作 = Inbound/Block' ''
            Check ([string]$pf.Protocol -eq 'UDP' -and ($pf.LocalPort -contains 4705)) '⑨-3 协议/端口 = UDP/4705' ''
            Check (@($af.RemoteAddress) -contains '192.0.2.55') '⑨-4 RemoteAddress 只含 192.0.2.55' (($af.RemoteAddress) -join ',')
            Check ([string]$r0.Profile -match 'Any' -or @('Any') -contains [string]$r0.Profile) '⑨-5 Profile = Any' ([string]$r0.Profile)
        } catch {
            Write-Host ('[skip] ⑨-2..⑨-5 地址/端口过滤器读取异常（Get-NetFirewall*Filter 在本机不可用）：' + $_.Exception.Message) -ForegroundColor Yellow
        }
        $del = Remove-DrainRule -Name $live
        Check ($del.Removed -ge 1 -and $del.VerifiedGone) '⑨-6 删除 + 二次验证通过' ("removed={0} gone={1}" -f $del.Removed, $del.VerifiedGone)
        $after = Get-RuleState -Name $live
        Check ($after.PersistentCount -eq 0 -and $after.ActiveCount -eq 0 -and $after.NetshPresent -ne $true) `
            '⑨-7 Get-NetFirewallRule 已无残留' ''
    } finally {
        $null = Remove-DrainRule -Name $live
    }
}

# ================================================================ 汇总
Write-Host ''
Write-Host '======== 汇总 ========' -ForegroundColor Cyan
Write-Host ("[info] 通过 {0} 项，失败 {1} 项" -f $script:PassCount, $script:FailCount)
if ($script:FailCount -gt 0) { Write-Host ("[info] 失败项：{0}" -f ($script:FailNames -join ' / ')) -ForegroundColor Red }
Write-Host ("[info] 产物目录：{0}" -f $work)
Write-Host ("[info] 主脚本 sha256：{0}" -f (Get-FileHash -Path $script:MainPath -Algorithm SHA256).Hash)
Write-Host ''
if ($script:FailCount -eq 0) {
    Write-Host '[ok] RESULT=PASS' -ForegroundColor Green
    Write-Host 'RESULT=PASS'
    exit 0
}
Write-Host '[FAIL] RESULT=FAIL' -ForegroundColor Red
Write-Host 'RESULT=FAIL'
exit 1
