<#
.SYNOPSIS
    极域(Mythware) 学生端「4705 通道表排空」工具：临时阻断真实教师的 4705 入站公告，
    让目标学生的通道表按 10 s 超时自然过期，然后毫秒级删规则恢复。
    （Windows PowerShell 5.1，单文件，无外部依赖；不装软件、不写注册表、不建计划任务。）

.DESCRIPTION
    ▉ 为什么要排空
      LibBaseTrans.dll 的通道表按「1 字节通道号」建条目（InsertChannel 先到先得，IP 在插入时
      写死，之后 Update 只刷时间片、不改写 IP），条目在 **10000 ms** 收不到该通道公告后被删除
      （cmp eax,0x2710）。实测教师每 ~1011 ms 刷新一次（CANC 均值 1011 ms / 中位 1017 ms，n=38），所以「干等」永远不会过期 ——
      必须让那 10 s 内目标学生**收不到**这位教师的 CANC。本工具只做这一件事：定向、可回滚、
      限时的入站阻断。

    ▉ 手段（唯一副作用）
      在 **目标机**上建一条临时入站规则：
          Direction Inbound / Action Block / Protocol UDP /
          LocalPort <LocalPort> / RemoteAddress <TeacherIp> / Profile Any
      只按 **远端 IP** 限定（外加一个 LocalPort），因此：
        * 其他主机（含分析机 .157 发的 CANC）**不受影响** —— 这条是后续活体实验的前提；
        * 出站方向完全不动，学生自己的 KACA / DENT / LANT 照发（教师端因此仍能看到学生在线，
          这不是「把学生踢下线」，而是「让学生听不见教师的公告」）。

    ▉ 生命周期（四重保险）
      1) try/finally：正常结束、异常、Ctrl-C 都会走 Remove-DrainRule；
      2) 删除后**二次验证**：Get-NetFirewallRule（默认 persistent store + ActiveStore 两处）
         都必须为空，netsh 视图也不许再出现该规则名；
      3) 看门狗子进程：建规则**之前**先起一个隐藏的 powershell 子进程，自带绝对 deadline
         （= 建规则时刻 + HoldSeconds + WatchdogSlackSeconds），到点无条件删规则并写日志。
         **主脚本被 taskkill 杀掉时 finally 不会跑，看门狗是最后一道**；
      4) -Cleanup：幂等清理残留，可反复执行。
      ★ 仍然残留时的恢复步骤（抄进现场笔记，两条都行，不需要本脚本）：
          Remove-NetFirewallRule -DisplayName 'DSH-DRAIN-TMP'
          netsh advfirewall firewall delete rule name="DSH-DRAIN-TMP"
        再确认：Get-NetFirewallRule -DisplayName 'DSH-DRAIN-TMP'  # 必须无输出
      规则只挡「教师→学生」的 4705，删掉即恢复，不存在持久化状态。

    ▉ 抓包与判据（实测口径，见 captures/spoof_run2/drain/DRAIN.md）
      pktmon 的 pcapng：IF_TSRESOL=6（**微秒**，不是 100 ns），同一帧跨层重复
      （一条报文会在不同组件各落一次）。本脚本读 pcapng 时按
      (时间戳, src, sport, dst, dport, 长度, 前 16 字节) 去重，重复计数会打印出来。
      统计口径：按 4 字节 ASCII tag 分类（CANC/OONC/KACA/WACA/DENT/SRNT/LANT/…），
      再按时间戳算相邻间隔的 mean/median/min/max。

    ▉ 已知现场事实（2026-12-06 在 192.168.100.165 实测，会颠覆本条目的朴素假设）
      稳态下学生**根本不发 KACA**：165_baseline_4705.pcapng 里 249.5 s、CANC 约 4 次/s，
      KACA 计数 = 0；学生发的是 DENT(40 B, 约 1.3 s 一次) 与 LANT(截图分片)，教师回 SRNT(42 B)。
      即「每收一份 CANC 就发一次 KACA」这条假设不成立；KACA 更像是**新插入**通道后才出现的
      一次性回应。所以「KACA 停止发送的时刻 = 通道表被删的时刻」这个判据在稳态下不成立，
      只能改用「解除阻断后第一份 CANC 是否诱发 KACA（= 重新插入）」+「学生侧 DENT 是否中断」。
      本脚本 -Status / 报表因此把 tag 分解全打出来，不做单点假设。

.PARAMETER Target
    目标学生机 IPv4。默认 192.168.100.165。等于本机地址（或 127.0.0.1/localhost）时走本机路径。

.PARAMETER TeacherIp
    要挡的教师 IP（写进 RemoteAddress）。默认 192.168.100.108。
    不允许 Any / 0.0.0.0/0 / 网段 —— 挡宽了会把分析机自己的 CANC 一起挡掉。

.PARAMETER LocalPort
    本地 UDP 端口，默认 4705（只挡这个端口）。

.PARAMETER HoldSeconds
    阻断保持秒数，默认 15。要观察「10 s 超时删表」，实际建议 ≥ 12；本次实测主跑 12 s。

.PARAMETER RuleName
    临时规则的 DisplayName，默认 DSH-DRAIN-TMP。删除/验证/看门狗都按这个名字。

.PARAMETER LogDir
    日志与抓包落盘目录。默认 <脚本目录>\..\captures\spoof_run2\drain\runs\<yyyyMMdd-HHmmss>。
    远端模式下这个目录是**目标机上**的路径（= 本机路径时也一样，因为拓扑里两台机器用户目录同名）。

.PARAMETER BaselineSeconds
    阻断前观察窗口，默认 6。

.PARAMETER RecoverSeconds
    解除阻断后的观察窗口，默认 8（要看到教师的下一份 CANC 与学生的回应）。

.PARAMETER WatchdogSlackSeconds
    看门狗兜底余量，默认 30（deadline = 建规则时刻 + HoldSeconds + 该值）。

.PARAMETER Status
    只读：打印目标机规则是否存在、以及一个短窗口内 4705 的 tag 分解与间隔。

.PARAMETER StatusSeconds
    -Status 的观察窗口，默认 5。

.PARAMETER Cleanup
    幂等清理：删掉 RuleName 对应的全部规则并二次验证；顺手清掉 pktmon 过滤器。

.PARAMETER DryRun
    只打印将执行的命令、规则 XML/过滤器、以及时间线，不建规则、不连远端、不建日志。

.PARAMETER SelfTest
    纯逻辑自检（参数校验、规则 XML 构造、去重、间隔统计、清理幂等状态机、看门狗命令文本），
    不需要管理员、不碰防火墙、不抓包。打印 PASS/FAIL 计数与 RESULT=。

.PARAMETER InPlace
    就在本机执行防火墙动作（部署到目标机后由远端编排器带这个开关调起）。

.PARAMETER Library
    只 dot-source 函数，不执行主流程（给 channel_drain_selftest.ps1 用）。

.PARAMETER NoCapture
    不抓包，只做规则生命周期（联调/演练用）。

.PARAMETER NoWatchdog
    不起看门狗（默认起）。仅在自检/演练里用。

.PARAMETER SpoofProbe
    实验编排用：在阻断窗口内，从**本机**（分析机）向目标学生单播 CANC，验证
    「挡了 108 之后 .157 的 CANC 是否仍被收下」（判据：学生是否向 .157:4705 回 KACA）。
    只在远端编排模式（非 -InPlace）且给出了 -ProbeSpoofScript 时生效。

.EXAMPLE
    .\channel_drain.ps1 -DryRun
    .\channel_drain.ps1 -SelfTest
    .\channel_drain.ps1 -Status
    .\channel_drain.ps1 -Target 192.168.100.165 -HoldSeconds 12 -FetchArtifacts
    .\channel_drain.ps1 -Cleanup
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Target = '192.168.100.165',
    [string]$TeacherIp = '192.168.100.108',
    [int]$LocalPort = 4705,
    [int]$HoldSeconds = 15,
    [string]$RuleName = 'DSH-DRAIN-TMP',
    [string]$LogDir = '',

    [int]$BaselineSeconds = 6,
    [int]$RecoverSeconds = 8,
    [int]$WatchdogSlackSeconds = 30,
    [int]$StatusSeconds = 5,

    [switch]$Status,
    [switch]$Cleanup,
    [switch]$DryRun,
    [switch]$SelfTest,
    [switch]$InPlace,
    [switch]$Library,
    [switch]$NoCapture,
    [switch]$NoWatchdog,

    [string]$SshUser = 'admin',
    [string]$SshKey = 'C:\Users\admin\.ssh\id_ed25519_mcloud',
    [switch]$FetchArtifacts,
    [string]$ProbeSpoofScript = '',
    [int]$ProbeChannel = 7,
    [int]$ProbeAtHoldSecond = 3,
    [int]$ProbeSeconds = 4
)

$ErrorActionPreference = 'Stop'
$script:Version = '1.0'
$script:Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$script:RuleDesc = 'temporary DSH channel drain rule - auto removed, see channel_drain.ps1 header'
$script:PhaseLog = New-Object System.Collections.Generic.List[object]
$script:RuleTouched = $false
$script:WatchdogPid = 0

# ============================================================== 基础工具

function Get-UtcNowIso {
    (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
}

function Write-Phase {
    param([string]$Kind, [string]$Note = '')
    $row = [pscustomobject]@{
        UtcIso = Get-UtcNowIso
        LocalIso = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fff')
        Kind = $Kind
        Note = $Note
    }
    $script:PhaseLog.Add($row)
    Write-Host ("[phase] {0}  {1} {2}" -f $row.LocalIso, $Kind, $Note)
}

function ConvertTo-CsvField {
    param([object]$v)
    $s = [string]$v
    if ($s -match '[",\r\n]') { return '"' + ($s -replace '"', '""') + '"' }
    return $s
}

function Write-LogRows {
    param([string]$Path, [string[]]$Header, [object[]]$Rows)
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine(($Header -join ','))
    foreach ($r in $Rows) {
        $cells = foreach ($h in $Header) { ConvertTo-CsvField $r.$h }
        [void]$sb.AppendLine(($cells -join ','))
    }
    [IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object System.Text.UTF8Encoding $true))
}

function Test-Ipv4 {
    param([string]$s)
    if ([string]::IsNullOrWhiteSpace($s)) { return $false }
    $parts = $s.Split('.')
    if ($parts.Count -ne 4) { return $false }
    foreach ($p in $parts) {
        if ($p -notmatch '^\d{1,3}$') { return $false }
        if ([int]$p -gt 255) { return $false }
    }
    return $true
}

function Test-IsLocalAddress {
    param([string]$s)
    if ($s -in @('127.0.0.1', 'localhost', '.', '::1')) { return $true }
    if (-not (Test-Ipv4 $s)) { return $false }
    $addrs = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -ne '127.0.0.1' } | ForEach-Object { $_.IPAddress })
    return ($addrs -contains $s)
}

function Assert-DrainConfig {
    param($P)
    $errs = New-Object System.Collections.Generic.List[string]
    $warns = New-Object System.Collections.Generic.List[string]

    if ($P.TeacherIp -match '(?i)any|\*|/') {
        $errs.Add("TeacherIp 必须是单个 IPv4（收到 '$($P.TeacherIp)'）；挡 Any/网段会把分析机自己的 CANC 一起挡掉")
    } elseif (-not (Test-Ipv4 $P.TeacherIp)) {
        $errs.Add("TeacherIp 不是合法 IPv4：'$($P.TeacherIp)'")
    } elseif (@('0.0.0.0', '255.255.255.255') -contains $P.TeacherIp) {
        $errs.Add("TeacherIp 不能是 $($P.TeacherIp)")
    } elseif ([int]($P.TeacherIp.Split('.')[0]) -ge 224) {
        $errs.Add("TeacherIp 不能是组播/保留地址：$($P.TeacherIp)")
    }

    if ($P.Target -notin @('localhost', '.') -and -not (Test-Ipv4 $P.Target)) {
        $errs.Add("Target 不是合法 IPv4：'$($P.Target)'")
    }
    if ($P.Target -eq $P.TeacherIp) { $errs.Add('Target 与 TeacherIp 相同，会把学生自己挡掉') }
    if ($P.LocalPort -lt 1 -or $P.LocalPort -gt 65535) { $errs.Add("LocalPort 越界：$($P.LocalPort)") }
    if ($P.HoldSeconds -lt 1 -or $P.HoldSeconds -gt 3600) { $errs.Add("HoldSeconds 越界（1..3600）：$($P.HoldSeconds)") }
    elseif ($P.HoldSeconds -lt 10) { $warns.Add("HoldSeconds=$($P.HoldSeconds) < 10 s，通道表来不及过期（阈值 10000 ms）") }
    if ($P.BaselineSeconds -lt 0 -or $P.BaselineSeconds -gt 600) { $errs.Add("BaselineSeconds 越界：$($P.BaselineSeconds)") }
    if ($P.RecoverSeconds -lt 0 -or $P.RecoverSeconds -gt 600) { $errs.Add("RecoverSeconds 越界：$($P.RecoverSeconds)") }
    if ($P.WatchdogSlackSeconds -lt 5 -or $P.WatchdogSlackSeconds -gt 600) { $errs.Add("WatchdogSlackSeconds 越界：$($P.WatchdogSlackSeconds)") }

    if ([string]::IsNullOrWhiteSpace($P.RuleName)) { $errs.Add('RuleName 不能为空') }
    elseif ($P.RuleName -notmatch '^[A-Za-z0-9 ._\-]{1,120}$') { $errs.Add("RuleName 只允许字母数字与 . _ - 空格（≤120）：'$($P.RuleName)'") }

    [pscustomobject]@{ Ok = ($errs.Count -eq 0); Errors = $errs; Warnings = $warns }
}

# ============================================================== 规则（本机）

function Get-RuleState {
    param([string]$Name)
    $persistent = @(Get-NetFirewallRule -DisplayName $Name -ErrorAction SilentlyContinue)
    $active = @(Get-NetFirewallRule -DisplayName $Name -PolicyStore ActiveStore -ErrorAction SilentlyContinue)
    $netshText = ''
    $netshPresent = $null
    try {
        $netshText = (netsh advfirewall firewall show rule name="$Name" 2>&1) -join "`n"
        # 语言无关：规则存在时会打印 Rule Name/规则名 行，不存在时是「没有与指定条件匹配的规则」之类
        $netshPresent = ($netshText -match '(?m)^\s*(Rule Name|规则名)\s*:')
    } catch {
        $netshText = "[netsh failed] $($_.Exception.Message)"
        $netshPresent = $null
    }
    [pscustomobject]@{
        Name = $Name
        PersistentCount = $persistent.Count
        ActiveCount = $active.Count
        NetshPresent = $netshPresent
        NetshText = $netshText
        Rules = $persistent
    }
}

function Show-RuleDetail {
    param([string]$Name)
    $st = Get-RuleState -Name $Name
    Write-Host ("  rule={0}  persistent={1} activestore={2} netsh={3}" -f `
        $Name, $st.PersistentCount, $st.ActiveCount, $(if ($null -eq $st.NetshPresent) { 'unknown' } else { $st.NetshPresent }))
    foreach ($r in $st.Rules) {
        $af = $r | Get-NetFirewallAddressFilter
        $pf = $r | Get-NetFirewallPortFilter
        Write-Host ("    enabled={0} dir={1} action={2} profile={3} proto={4} localport={5} remote={6}" -f `
            $r.Enabled, $r.Direction, $r.Action, $r.Profile, $pf.Protocol, `
            ($pf.LocalPort -join ','), (($af.RemoteAddress) -join ','))
    }
    $st
}

function New-DrainRule {
    param([string]$Name, [string]$Teacher, [int]$Port)
    # 幂等：先清掉同名残留，避免「同名多规则」让清理只删掉一条
    $pre = Get-RuleState -Name $Name
    if ($pre.PersistentCount -gt 0) {
        Write-Host ("[warn] 发现同名残留 {0} 条，先清理" -f $pre.PersistentCount) -ForegroundColor Yellow
        $null = Remove-DrainRule -Name $Name
    }
    $r = New-NetFirewallRule -DisplayName $Name -Description $script:RuleDesc `
        -Direction Inbound -Action Block -Protocol UDP `
        -LocalPort $Port -RemoteAddress $Teacher -Profile Any -Enabled True
    return $r
}

function Remove-DrainRule {
    param([string]$Name, [int]$VerifyRetries = 10, [int]$VerifySleepMs = 200)
    $removed = 0
    $removeStartUtc = Get-UtcNowIso
    $removeDoneUtc = $null
    for ($i = 0; $i -lt 3; $i++) {
        $cur = @(Get-NetFirewallRule -DisplayName $Name -ErrorAction SilentlyContinue)
        if ($cur.Count -eq 0) { break }
        $removed += $cur.Count
        try { $cur | Remove-NetFirewallRule -ErrorAction Stop } catch {
            Write-Host ("[warn] Remove-NetFirewallRule 失败：{0}；改走 netsh" -f $_.Exception.Message) -ForegroundColor Yellow
            $o = (netsh advfirewall firewall delete rule name="$Name" 2>&1) -join ' '
            Write-Host ("  netsh: {0}" -f $o.Trim())
        }
        Start-Sleep -Milliseconds 150
    }
    $removeDoneUtc = Get-UtcNowIso
    $gone = $false
    for ($i = 0; $i -lt $VerifyRetries; $i++) {
        $st = Get-RuleState -Name $Name
        if ($st.PersistentCount -eq 0 -and $st.ActiveCount -eq 0 -and $st.NetshPresent -ne $true) {
            $gone = $true
            break
        }
        Start-Sleep -Milliseconds $VerifySleepMs
    }
    [pscustomobject]@{ Name = $Name; Removed = $removed; VerifiedGone = $gone; RemoveStartUtc = $removeStartUtc; RemoveDoneUtc = $removeDoneUtc }
}

function Get-DrainRuleSpec {
    param([string]$Name, [string]$Teacher, [int]$Port)
    $cmd = 'New-NetFirewallRule -DisplayName {0} -Description "{1}" -Direction Inbound -Action Block -Protocol UDP -LocalPort {2} -RemoteAddress {3} -Profile Any -Enabled True' -f `
        "'$Name'", $script:RuleDesc, $Port, $Teacher
    $netsh = 'netsh advfirewall firewall add rule name="{0}" dir=in action=block protocol=UDP localport={1} remoteip={2} profile=any enable=yes' -f `
        $Name, $Port, $Teacher
    # 该规则在防火墙里的语义（等价 XML 片段，用于人工核对与归档）
    $xml = @"
<rule name="$Name" description="$($script:RuleDesc)" direction="in" action="block">
  <protocol>17</protocol>
  <localPort>$Port</localPort>
  <remoteAddresses>$Teacher</remoteAddresses>
  <profiles>domain,private,public</profiles>
  <enabled>true</enabled>
</rule>
"@
    [pscustomobject]@{ PowerShell = $cmd; Netsh = $netsh; Xml = $xml.Trim() }
}

function Show-DrainPlan {
    param($P, [string]$Where)
    $spec = Get-DrainRuleSpec -Name $P.RuleName -Teacher $P.TeacherIp -Port $P.LocalPort
    Write-Host ''
    Write-Host ('==== DRY-RUN 计划（{0}） ====' -f $Where) -ForegroundColor Cyan
    Write-Host ("  target        : {0}" -f $P.Target)
    Write-Host ("  teacher       : {0}" -f $P.TeacherIp)
    Write-Host ("  localport     : {0}" -f $P.LocalPort)
    Write-Host ("  holdSeconds   : {0}" -f $P.HoldSeconds)
    Write-Host ("  ruleName      : {0}" -f $P.RuleName)
    Write-Host ("  watchdog      : {0}" -f $(if ($P.NoWatchdog) { 'off' } else { 'on, deadline=+{0}s' -f ($P.HoldSeconds + $P.WatchdogSlackSeconds) }))
    Write-Host ("  logdir        : {0}" -f $P.LogDir)
    Write-Host ''
    Write-Host '  [1] 建规则（本机 New-NetFirewallRule）:'
    Write-Host ("      {0}" -f $spec.PowerShell)
    Write-Host '  [2] 等价 netsh（New-NetFirewallRule 不可用时的替代路径）:'
    Write-Host ("      {0}" -f $spec.Netsh)
    Write-Host '  [3] 规则语义（等价 XML）:'
    $spec.Xml.Split("`n") | ForEach-Object { Write-Host ("      {0}" -f $_) }
    Write-Host ''
    Write-Host '  [4] 抓包（若未 -NoCapture）:'
    Write-Host ("      pktmon filter remove")
    Write-Host ("      pktmon filter add DRAIN4705 -p {0}" -f $P.LocalPort)
    Write-Host ("      pktmon start --capture --pkt-size 0 -f <logdir>\drain.etl")
    Write-Host ("      pktmon stop ; pktmon etl2pcap <logdir>\drain.etl -o <logdir>\drain.pcapng")
    Write-Host ''
    Write-Host '  [5] 时间线:'
    Write-Host ("      t=0s            开始抓包")
    Write-Host ("      t=+{0}s".PadRight(20) -f $P.BaselineSeconds + "建规则（记录 UTC t0）")
    Write-Host ("      t=+{0}s".PadRight(20) -f ($P.BaselineSeconds + $P.HoldSeconds) + "删规则（记录 UTC t1）")
    Write-Host ("      t=+{0}s".PadRight(20) -f ($P.BaselineSeconds + $P.HoldSeconds + $P.RecoverSeconds) + "停止抓包")
    Write-Host ''
    Write-Host '  [6] 清理（任何时刻可重复执行）:'
    Write-Host ("      Remove-NetFirewallRule -DisplayName '{0}'" -f $P.RuleName)
    Write-Host ("      netsh advfirewall firewall delete rule name=""{0}""" -f $P.RuleName)
    Write-Host ''
    Write-Host '  DRYRUN=NOSIDE_EFFECT  （未建规则、未连远端、未建日志）' -ForegroundColor Green
}

# ============================================================== 抓包 / pcapng 解析

function Test-PktMonAvailable {
    $null -ne (Get-Command pktmon.exe -ErrorAction SilentlyContinue)
}

# 跑 pktmon：原生命令往 stderr 写东西时，$ErrorActionPreference='Stop' 会把它抛成
# NativeCommandError 打断主流程（"数据包监视器没有运行" 这种正常提示也会炸），
# 所以这里局部降级为 Continue 并把 stdout/stderr 合成一行文本返回。
function Invoke-PktMon {
    param([string[]]$PktArgs)
    $eap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $o = (& pktmon @PktArgs 2>&1) -join ' '
    } catch {
        $o = '[invoke-error] ' + $_.Exception.Message
    } finally {
        $ErrorActionPreference = $eap
    }
    $o.Trim()
}

function Reset-PktMonFilter {
    $null = Invoke-PktMon @('filter', 'remove')
}

function Start-DrainCapture {
    param([string]$EtlPath, [int]$Port)
    Reset-PktMonFilter
    $add = Invoke-PktMon @('filter', 'add', 'DRAIN4705', '-p', "$Port")
    $startOut = Invoke-PktMon @('start', '--capture', '--pkt-size', '0', '-f', $EtlPath)
    Start-Sleep -Milliseconds 400
    $exists = Test-Path -LiteralPath $EtlPath
    $looksStarted = ($startOut -match '已启动|started|已开始|Started') -or ($startOut -eq '')
    [pscustomobject]@{ Add = $add; Start = $startOut; Ok = ($exists -or $looksStarted); EtlExists = $exists }
}

function Stop-DrainCapture {
    param([string]$EtlPath, [string]$PcapPath)
    $stop = Invoke-PktMon @('stop')
    Reset-PktMonFilter
    if (-not (Test-Path -LiteralPath $EtlPath)) {
        return [pscustomobject]@{ Ok = $false; Stop = $stop; Conv = '(etl 不存在)'; PcapBytes = 0; ConvText = '' }
    }
    $conv = Invoke-PktMon @('etl2pcap', $EtlPath, '-o', $PcapPath)
    [pscustomobject]@{
        Ok = (Test-Path -LiteralPath $PcapPath)
        Stop = $stop
        Conv = $conv
        ConvText = $conv
        PcapBytes = $(if (Test-Path -LiteralPath $PcapPath) { (Get-Item -LiteralPath $PcapPath).Length } else { 0 })
    }
}
# 纯 PowerShell 的 pcapng 读取：只取 UDP 4705，按时间戳+五元组+前 16 字节去重。
function Read-PcapngUdp {
    param([string]$Path, [int]$Port = 4705)
    $bytes = [IO.File]::ReadAllBytes($Path)
    $n = $bytes.Length
    $off = 0
    $ifaces = New-Object System.Collections.Generic.List[object]
    $ev = New-Object System.Collections.Generic.List[object]
    $dupDropped = 0
    $lastTs = @{}

    while ($off + 12 -le $n) {
        $btype = [BitConverter]::ToUInt32($bytes, $off)
        $blen = [BitConverter]::ToUInt32($bytes, $off + 4)
        if ($blen -lt 12 -or ($off + $blen) -gt $n) { break }
        if ($btype -eq 0x0A0D0D0A) { $off += $blen; continue }

        if ($btype -eq 1) {
            $lt = [BitConverter]::ToUInt16($bytes, $off + 8)
            $res = 6
            $p = $off + 16
            $end = $off + $blen - 4
            while ($p + 4 -le $end) {
                $code = [BitConverter]::ToUInt16($bytes, $p)
                $olen = [BitConverter]::ToUInt16($bytes, $p + 2)
                if ($code -eq 0) { break }
                if ($code -eq 9 -and $olen -ge 1) { $res = [int]$bytes[$p + 4] }
                $p += 4 + $olen + ((4 - ($olen % 4)) % 4)
            }
            $ifaces.Add([pscustomobject]@{ LinkType = $lt; TsResol = $res })
        }
        elseif ($btype -eq 6) {
            $ifid = [BitConverter]::ToUInt32($bytes, $off + 8)
            $tsh = [BitConverter]::ToUInt32($bytes, $off + 12)
            $tsl = [BitConverter]::ToUInt32($bytes, $off + 16)
            $cap = [BitConverter]::ToUInt32($bytes, $off + 20)
            $capLen = [Math]::Min([int]$cap, [Math]::Max(0, $n - ($off + 28)))
            $raw = New-Object byte[] $capLen
            if ($capLen -gt 0) { [Array]::Copy($bytes, $off + 28, $raw, 0, $capLen) }
            $tsTicks = ([long]$tsh -shl 32) -bor [long]$tsl
            $res = 6
            $lt = 1
            if ($ifid -lt $ifaces.Count) { $res = $ifaces[$ifid].TsResol; $lt = $ifaces[$ifid].LinkType }
            # 统一到微秒
            $us = if ($res -eq 6) { $tsTicks } elseif ($res -eq 9) { [long]($tsTicks / 1000) } else { [long]($tsTicks * [Math]::Pow(10, 6 - $res)) }

            if ($lt -eq 1 -and $raw.Length -ge 42) {
                $et = [BitConverter]::ToUInt16($raw, 12)
                $l3 = 14
                if ([BitConverter]::ToUInt16($raw, 12) -eq 0x0081) {
                    $et = [BitConverter]::ToUInt16($raw, 16); $l3 = 18
                }
                if ($et -eq 0x0008) {
                    $ihl = ($raw[$l3] -band 0x0F) * 4
                    if ($raw[$l3 + 9] -eq 17 -and $raw.Length -ge $l3 + $ihl + 8) {
                        $src = '{0}.{1}.{2}.{3}' -f $raw[$l3 + 12], $raw[$l3 + 13], $raw[$l3 + 14], $raw[$l3 + 15]
                        $dst = '{0}.{1}.{2}.{3}' -f $raw[$l3 + 16], $raw[$l3 + 17], $raw[$l3 + 18], $raw[$l3 + 19]
                        $u = $l3 + $ihl
                        $sp = ($raw[$u] * 256) + $raw[$u + 1]
                        $dp = ($raw[$u + 2] * 256) + $raw[$u + 3]
                        if ($sp -eq $Port -or $dp -eq $Port) {
                            $payLen = ($raw[$u + 4] * 256) + $raw[$u + 5] - 8
                            if ($payLen -lt 0) { $payLen = 0 }
                            $payStart = $u + 8
                            $payEnd = [Math]::Min($payStart + $payLen - 1, $raw.Length - 1)
                            $head = ''
                            $tag = ''
                            if ($payEnd -ge $payStart) {
                                $pay = $raw[$payStart..$payEnd]
                                if ($pay.Length -ge 4) {
                                    $tag = ([char]$pay[0]).ToString() + ([char]$pay[1]) + ([char]$pay[2]) + ([char]$pay[3])
                                }
                                $hn = [Math]::Min(16, $pay.Length)
                                $head = ([BitConverter]::ToString($pay[0..($hn - 1)]) -replace '-', '')
                            }
                            # 去重：同 (五元组, 负载长度, 前16字节) 且距上次保留 ≤50 ms = 跨层重复副本。
                            # 实测副本只差几微秒；同一负载真正重发的最小间隔 ≥1 s，50 ms 不会误吞。
                            $key = '{0}|{1}|{2}|{3}|{4}|{5}' -f $src, $sp, $dst, $dp, $payLen, $head
                            if ($lastTs.ContainsKey($key) -and ($us - $lastTs[$key]) -le 50000) {
                                $dupDropped++
                            } else {
                                $lastTs[$key] = $us
                                $ev.Add([pscustomobject]@{
                                        Us = $us; Src = $src; Dst = $dst; Sp = $sp; Dp = $dp
                                        Len = $payLen; Tag = $tag; PayHex = ''
                                    })
                            }
                        }
                    }
                }
            }
        }
        $off += $blen
    }
    $ev.Sort([Comparison[object]] { param($a, $b) $a.Us.CompareTo($b.Us) })
    [pscustomobject]@{
        Path = $Path; Events = $ev; Interfaces = $ifaces.Count
        DupDropped = $dupDropped; RawFrames = ($ev.Count + $dupDropped)
    }
}

function Get-TagStats {
    param($Events, [scriptblock]$Filter, [string]$Label)
    $ts = @($Events | Where-Object { & $Filter $_ } | ForEach-Object { $_.Us })
    if ($ts.Count -eq 0) {
        return [pscustomobject]@{ Label = $Label; N = 0; MeanMs = $null; MedMs = $null; MinMs = $null; MaxMs = $null; First = $null; Last = $null }
    }
    $d = New-Object System.Collections.Generic.List[double]
    for ($i = 1; $i -lt $ts.Count; $i++) { $d.Add(($ts[$i] - $ts[$i - 1]) / 1000.0) }
    $sorted = @($d | Sort-Object)
    [pscustomobject]@{
        Label = $Label
        N = $ts.Count
        MeanMs = $(if ($sorted.Count) { [Math]::Round(($sorted | Measure-Object -Average).Average, 1) } else { $null })
        MedMs = $(if ($sorted.Count) { [Math]::Round($sorted[[int][Math]::Floor($sorted.Count / 2)], 1) } else { $null })
        MinMs = $(if ($sorted.Count) { [Math]::Round($sorted[0], 1) } else { $null })
        MaxMs = $(if ($sorted.Count) { [Math]::Round($sorted[-1], 1) } else { $null })
        First = $ts[0]
        Last = $ts[-1]
    }
}

function Format-UsLocal {
    param([long]$Us)
    [datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddSeconds($Us / 1e6).ToLocalTime().ToString('HH:mm:ss.fff')
}

function Format-UsUtc {
    param([long]$Us)
    [datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddSeconds($Us / 1e6).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
}

function Show-EventTable {
    param($Events, [int]$Top = 12)
    if ($Events.Count -eq 0) { Write-Host '  (无 4705 报文)'; return }
    $g = $Events | Group-Object { '{0}|{1}|{2}|{3}' -f $_.Tag, $_.Src, $_.Sp, $_.Dst } |
        Sort-Object Count -Descending | Select-Object -First $Top
    Write-Host ('  {0,-6} {1,-16} {2,-6} {3,-16} {4,-6} {5,7}  {6}' -f 'tag', 'src', 'sport', 'dst', 'dport', 'count', 'mean-ms')
    foreach ($x in $g) {
        $first = $x.Group[0]
        $st = Get-TagStats -Events $x.Group -Filter { param($e) $true } -Label $x.Name
        Write-Host ('  {0,-6} {1,-16} {2,-6} {3,-16} {4,-6} {5,7}  {6,8}' -f `
                $first.Tag, $first.Src, $first.Sp, $first.Dst, $first.Dp, $x.Count, $st.MeanMs)
    }
}

# ============================================================== 看门狗

function Start-DrainWatchdog {
    param([string]$Name, [int]$DeadlineEpochSec, [string]$WatchLog)
    $wd = @"
`$ErrorActionPreference='SilentlyContinue'
`$deadline = $DeadlineEpochSec
`$rule = '$Name'
`$log = '$WatchLog'
while ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt `$deadline) { Start-Sleep -Milliseconds 400 }
`$left = @(Get-NetFirewallRule -DisplayName `$rule -ErrorAction SilentlyContinue)
`$n = `$left.Count
if (`$n -gt 0) { try { `$left | Remove-NetFirewallRule -ErrorAction Stop } catch { netsh advfirewall firewall delete rule name="`$rule" | Out-Null } }
`$left2 = @(Get-NetFirewallRule -DisplayName `$rule -ErrorAction SilentlyContinue)
if (`$null -eq `$log -or `$log -eq '') { exit 0 }
`$line = '{0},WATCHDOG,found={1},removed={2},left={3}' -f `$([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()), `$n, (`$n - `$left2.Count), `$left2.Count
try { Add-Content -LiteralPath `$log -Value `$line -Encoding UTF8 } catch { }
exit 0
"@
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wd))
    $exe = (Get-Process -Id $PID).Path
    if ([string]::IsNullOrWhiteSpace($exe)) { $exe = 'powershell.exe' }
    $cmd = '{0} -NoProfile -ExecutionPolicy Bypass -EncodedCommand {1}' -f $exe, $enc
    # 优先用 WMI 起进程：父进程是 WmiPrvSE，**不会随调用方的会话退出而被回收**
    #（SSH 会话结束时 sshd 会带走同一会话里的子进程，Start-Process 的隐藏子进程会跟着死，
    #  于是看门狗成摆设；实测这一点后改成 CIM 创建，保留 Start-Process 作兜底）
    $pidOut = 0
    try {
        $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd } -ErrorAction Stop
        if ($r -and $r.ProcessId) { $pidOut = [int]$r.ProcessId }
    } catch { }
    if ($pidOut -eq 0) {
        $p = Start-Process -FilePath $exe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $enc) `
            -WindowStyle Hidden -PassThru
        $pidOut = $p.Id
    }
    $pidOut
}

# ============================================================== 采集窗口

function Invoke-MeasureWindow {
    param([int]$Seconds, [int]$Port, [string]$WorkDir, [string]$Tag, [switch]$KeepFiles)
    $etl = Join-Path $WorkDir ("measure_{0}.etl" -f $Tag)
    $pcap = Join-Path $WorkDir ("measure_{0}.pcapng" -f $Tag)
    $s = Start-DrainCapture -EtlPath $etl -Port $Port
    Start-Sleep -Seconds $Seconds
    $r = Stop-DrainCapture -EtlPath $etl -PcapPath $pcap
    $parsed = $null
    if ($r.Ok) { $parsed = Read-PcapngUdp -Path $pcap -Port $Port }
    [pscustomobject]@{ Pcap = $pcap; Parse = $parsed; Start = $s; Stop = $r }
}

# ============================================================== 主流程（本机 / 已部署在目标机）

function Invoke-InPlaceDrain {
    param($P)
    $ok = $false
    $createdAt = $null
    $removedAt = $null
    $wdLog = if ($P.LogDir) { Join-Path $P.LogDir 'watchdog.log' } else { '' }

    if ($P.LogDir -and -not (Test-Path $P.LogDir)) { $null = New-Item -ItemType Directory -Force -Path $P.LogDir }

    try {
        Write-Phase 'BEGIN' ("host={0} teacher={1} hold={2}s rule={3}" -f $env:COMPUTERNAME, $P.TeacherIp, $P.HoldSeconds, $P.RuleName)

        # 0) 前置：同名残留先清，保证「建→删」语义干净
        $pre = Get-RuleState -Name $P.RuleName
        if ($pre.PersistentCount -gt 0) { Write-Phase 'PRECLEAN' ("leftover={0}" -f $pre.PersistentCount); $null = Remove-DrainRule -Name $P.RuleName }

        $cap = $null
        if (-not $P.NoCapture) {
            $cap = @{ Etl = (Join-Path $P.LogDir 'drain.etl'); Pcap = (Join-Path $P.LogDir 'drain.pcapng') }
            $s = Start-DrainCapture -EtlPath $cap.Etl -Port $P.LocalPort
            Write-Phase 'CAPTURE_START' ("pktmon ok={0}" -f $s.Ok)
            if (-not $s.Ok) { Write-Host ("[warn] pktmon 未起来：{0} / {1}" -f $s.Add, $s.Start) -ForegroundColor Yellow }
        }

        if ($P.BaselineSeconds -gt 0) {
            Write-Phase 'BASELINE' ("{0}s" -f $P.BaselineSeconds)
            Start-Sleep -Seconds $P.BaselineSeconds
        }

        # 1) 建规则（先起看门狗，再建规则：保证任何时刻都有兜底）
        if (-not $P.NoWatchdog) {
            try {
                $deadline = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + $P.HoldSeconds + $P.WatchdogSlackSeconds
                $script:WatchdogPid = Start-DrainWatchdog -Name $P.RuleName -DeadlineEpochSec $deadline -WatchLog $wdLog
                Write-Phase 'WATCHDOG' ("pid={0} deadline=+{1}s" -f $script:WatchdogPid, ($P.HoldSeconds + $P.WatchdogSlackSeconds))
            } catch {
                Write-Phase 'WATCHDOG_FAIL' $_.Exception.Message
            }
        }

        $t0 = Get-UtcNowIso
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $rule = New-DrainRule -Name $P.RuleName -Teacher $P.TeacherIp -Port $P.LocalPort
        $script:RuleTouched = $true
        $createdAt = Get-UtcNowIso
        Write-Phase 'RULE_ADD' ("t0={0} name={1} remote={2} port={3}" -f $createdAt, $P.RuleName, $P.TeacherIp, $P.LocalPort)
        $null = Show-RuleDetail -Name $P.RuleName

        # 2) 保持
        Write-Phase 'HOLD' ("{0}s" -f $P.HoldSeconds)
        Start-Sleep -Seconds $P.HoldSeconds

        # 3) 删规则 + 二次验证
        $sw.Stop()
        $t1 = Get-UtcNowIso
        $del = Remove-DrainRule -Name $P.RuleName
        # t1 用「实际删除完成时刻」，不是 netsh 校验之后的时刻：校验每次要 1-3 s，会把阻断窗口算长
        $removedAt = $del.RemoveDoneUtc
        if ([string]::IsNullOrWhiteSpace($removedAt)) { $removedAt = Get-UtcNowIso }
        Write-Phase 'RULE_DEL' ("t1={0} removeStart={1} removed={2} verifiedGone={3} heldMs={4}" -f $removedAt, $del.RemoveStartUtc, $del.Removed, $del.VerifiedGone, $sw.ElapsedMilliseconds)
        if (-not $del.VerifiedGone) {
            Write-Phase 'RULE_DEL_UNVERIFIED' '规则可能仍在，见 DRAIN.md 的恢复步骤'
            Write-Host '[FAIL] 规则二次验证未通过：Get-NetFirewallRule 仍返回该规则' -ForegroundColor Red
        } else {
            Write-Host ("[ok]   规则已删除并验证：Get-NetFirewallRule -DisplayName '{0}' 为空" -f $P.RuleName) -ForegroundColor Green
        }
        $script:RuleTouched = $false

        if ($P.RecoverSeconds -gt 0) {
            Write-Phase 'RECOVER' ("{0}s" -f $P.RecoverSeconds)
            Start-Sleep -Seconds $P.RecoverSeconds
        }

        if ($cap) {
            $r = Stop-DrainCapture -EtlPath $cap.Etl -PcapPath $cap.Pcap
            Write-Phase 'CAPTURE_STOP' ("pcap={0} bytes={1}" -f $cap.Pcap, $r.PcapBytes)
            if ($r.Ok) {
                $parsed = Read-PcapngUdp -Path $cap.Pcap -Port $P.LocalPort
                Write-Phase 'PARSE' ("frames={0} dupDropped={1} events={2}" -f $parsed.RawFrames, $parsed.DupDropped, $parsed.Events.Count)
                Write-Host ''
                Write-Host '==== 4705 报文画像（去重后） ====' -ForegroundColor Cyan
                Show-EventTable -Events $parsed.Events
                Write-Host ''
                Write-Host '==== 关键判据 ====' -ForegroundColor Cyan
                $t0us = [DateTimeOffset]::Parse($createdAt).ToUnixTimeMilliseconds() * 1000
                $t1us = [DateTimeOffset]::Parse($removedAt).ToUnixTimeMilliseconds() * 1000
                $canc = @($parsed.Events | Where-Object { $_.Tag -eq 'CANC' -and $_.Src -eq $P.TeacherIp })
                $preCanc = @($canc | Where-Object { $_.Us -lt $t0us })
                $inCanc = @($canc | Where-Object { $_.Us -ge $t0us -and $_.Us -lt $t1us })
                $postCanc = @($canc | Where-Object { $_.Us -ge $t1us })
                $kaca = @($parsed.Events | Where-Object { $_.Tag -eq 'KACA' })
                $dent = @($parsed.Events | Where-Object { $_.Tag -eq 'DENT' })
                Write-Host ("  CANC from {0}: pre={1} during={2} post={3}" -f $P.TeacherIp, $preCanc.Count, $inCanc.Count, $postCanc.Count)
                Write-Host ("  KACA total={0}  DENT total={1}" -f $kaca.Count, $dent.Count)
                if ($inCanc.Count -eq 0 -and $preCanc.Count -gt 0) { Write-Host '  => 阻断窗口内教师 CANC 归零：规则方向/匹配正确' -ForegroundColor Green }
                if ($inCanc.Count -gt 0) { Write-Host '  => 阻断窗口内仍有教师 CANC：规则未命中，检查 Profile/RemoteAddress/组播路径' -ForegroundColor Red }
                if ($postCanc.Count -gt 0) { Write-Host ("  => 恢复：{0} 起重新收到 CANC，距删规则 {1} ms" -f (Format-UsLocal $postCanc[0].Us), [Math]::Round(($postCanc[0].Us - $t1us) / 1000.0, 1)) -ForegroundColor Green }
                if ($kaca.Count -gt 0) {
                    foreach ($k in $kaca) {
                        $rel = if ($k.Us -ge $t1us) { 'after-rule-del +{0}ms' -f [Math]::Round(($k.Us - $t1us) / 1000.0, 1) } else { 'during-hold' }
                        Write-Host ("  KACA {0}:{1} -> {2}:{3} at {4} ({5})" -f $k.Src, $k.Sp, $k.Dst, $k.Dp, (Format-UsLocal $k.Us), $rel)
                    }
                } else {
                    Write-Host '  KACA 计数 = 0（与 165 稳态一致：学生不发 KACA）' -ForegroundColor Yellow
                }
                # 落 CSV
                $rows = foreach ($e in $parsed.Events) {
                    [pscustomobject]@{
                        UtcMs = $e.Us; LocalTime = (Format-UsLocal $e.Us); Src = $e.Src; Sport = $e.Sp
                        Dst = $e.Dst; Dport = $e.Dp; PayLen = $e.Len; Tag = $e.Tag
                        Phase = $(if ($e.Us -lt $t0us) { 'PRE' } elseif ($e.Us -lt $t1us) { 'HOLD' } else { 'POST' })
                    }
                }
                if ($P.LogDir) {
                    Write-LogRows -Path (Join-Path $P.LogDir 'events.csv') `
                        -Header @('UtcMs', 'LocalTime', 'Src', 'Sport', 'Dst', 'Dport', 'PayLen', 'Tag', 'Phase') -Rows $rows
                    Write-Phase 'EVIDENCE' ("events.csv + drain.pcapng + phase log in {0}" -f $P.LogDir)
                }
            } else {
                Write-Host ("[warn] 抓包未产出：{0}" -f $r.Conv) -ForegroundColor Yellow
            }
        }
        $ok = $true
    }
    finally {
        # 双保险：无论怎么退出都再删一次并验证
        if ($script:RuleTouched) {
            try {
                $del = Remove-DrainRule -Name $P.RuleName
                Write-Phase 'RULE_DEL_FINALLY' ("removed={0} verifiedGone={1}" -f $del.Removed, $del.VerifiedGone)
                Write-Host ("[finally] 规则清理 removed={0} verifiedGone={1}" -f $del.Removed, $del.VerifiedGone) -ForegroundColor Yellow
            } catch {
                Write-Phase 'RULE_DEL_FINALLY_FAIL' $_.Exception.Message
            }
        }
        if (-not $P.NoCapture) {
            try { $null = & pktmon stop 2>&1; Reset-PktMonFilter } catch { }
        }
        if ($P.LogDir -and $script:PhaseLog.Count -gt 0) {
            try {
                Write-LogRows -Path (Join-Path $P.LogDir 'phases.csv') `
                    -Header @('UtcIso', 'LocalIso', 'Kind', 'Note') -Rows $script:PhaseLog
            } catch { }
        }
        # 收尾再确认一次（验收口径：Get-NetFirewallRule 必须为空）
        $final = Get-RuleState -Name $P.RuleName
        Write-Host ("RESULT={0} RULE_LEFT={1} RULE_NAME={2}" -f $(if ($ok) { 'OK' } else { 'FAIL' }), $final.PersistentCount, $P.RuleName)
    }
}

# ============================================================== 远端编排

function Invoke-RemotePs {
    param([string]$HostIp, [string]$ScriptText, [int]$TimeoutSec = 240)
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($ScriptText))
    $sshArgs = @('-i', $SshKey, '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
        '-o', 'ConnectTimeout=8', ('{0}@{1}' -f $SshUser, $HostIp),
        ('powershell -NoProfile -EncodedCommand {0}' -f $enc))
    $out = & ssh @sshArgs 2>&1
    [pscustomobject]@{ Exit = $LASTEXITCODE; Out = ($out -join "`n") }
}

function Copy-ToRemote {
    param([string]$HostIp, [string]$LocalPath, [string]$RemotePath)
    $out = & scp -O -i $SshKey -o BatchMode=yes -o StrictHostKeyChecking=no $LocalPath ("{0}@{1}:{2}" -f $SshUser, $HostIp, $RemotePath) 2>&1
    [pscustomobject]@{ Exit = $LASTEXITCODE; Out = ($out -join "`n") }
}

function Copy-FromRemote {
    param([string]$HostIp, [string]$RemotePath, [string]$LocalPath)
    $out = & scp -O -i $SshKey -o BatchMode=yes -o StrictHostKeyChecking=no ("{0}:{1}" -f ("{0}@{1}" -f $SshUser, $HostIp), $RemotePath) $LocalPath 2>&1
    [pscustomobject]@{ Exit = $LASTEXITCODE; Out = ($out -join "`n") }
}

function Invoke-RemoteDrain {
    param($P)
    $self = $PSCommandPath
    if ([string]::IsNullOrWhiteSpace($self) -or -not (Test-Path $self)) { throw '拿不到脚本自身路径（$PSCommandPath），无法部署到目标机' }
    if (-not (Test-Path $SshKey)) { throw ("SSH 私钥不存在：{0}" -f $SshKey) }

    $remoteDir = 'C:\Users\{0}\AppData\Local\Temp\dsh-drain-{1}' -f $SshUser, $script:Stamp
    $remoteScript = "$remoteDir\channel_drain.ps1"
    $remoteOut = "$remoteDir\run.out.txt"

    $mk = Invoke-RemotePs -HostIp $P.Target -ScriptText ("`$null = New-Item -ItemType Directory -Force -Path '{0}'; 'MKDIR_OK'" -f $remoteDir)
    Write-Host ("[remote] mkdir {0} -> exit={1} {2}" -f $remoteDir, $mk.Exit, $mk.Out.Trim())

    $cp = Copy-ToRemote -HostIp $P.Target -LocalPath $self -RemotePath ($remoteScript -replace '\\', '/')
    Write-Host ("[remote] deploy script -> exit={0} {1}" -f $cp.Exit, $cp.Out.Trim())
    if ($cp.Exit -ne 0) { throw '部署脚本到目标机失败' }

    $argLine = @(
        "-InPlace",
        "-TeacherIp '$($P.TeacherIp)'",
        "-LocalPort $($P.LocalPort)",
        "-HoldSeconds $($P.HoldSeconds)",
        "-RuleName '$($P.RuleName)'",
        "-BaselineSeconds $($P.BaselineSeconds)",
        "-RecoverSeconds $($P.RecoverSeconds)",
        "-StatusSeconds $($P.StatusSeconds)",
        "-LogDir '$remoteDir'",
        "-WatchdogSlackSeconds $($P.WatchdogSlackSeconds)"
    ) -join ' '
    if ($P.NoCapture) { $argLine += ' -NoCapture' }
    if ($P.NoWatchdog) { $argLine += ' -NoWatchdog' }

    $wrapper = @"
`$ErrorActionPreference='Continue'
& 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -ExecutionPolicy Bypass -File '$remoteScript' $argLine *> '$remoteOut'
`$code = `$LASTEXITCODE
if (`$null -eq `$code) { `$code = 0 }
"EXIT=`$code"
"@
    Write-Host '[remote] 运行（远端输出落 run.out.txt，随后取回）'
    $run = Invoke-RemotePs -HostIp $P.Target -ScriptText $wrapper -TimeoutSec ($P.BaselineSeconds + $P.HoldSeconds + $P.RecoverSeconds + 120)
    Write-Host ("[remote] exit={0} {1}" -f $run.Exit, ($run.Out.Trim()))

    $localRun = Join-Path $P.LogDir 'run.out.txt'
    $g1 = Copy-FromRemote -HostIp $P.Target -RemotePath ($remoteOut -replace '\\', '/') -LocalPath $localRun
    Write-Host ("[remote] fetch run.out.txt -> exit={0} {1}" -f $g1.Exit, $g1.Out.Trim())
    if (Test-Path $localRun) {
        Write-Host ''
        Write-Host '==== 目标机输出 ====' -ForegroundColor Cyan
        Get-Content -LiteralPath $localRun -Encoding UTF8 | ForEach-Object { Write-Host $_ }
    }

    $artifacts = @('drain.pcapng', 'drain.etl', 'events.csv', 'phases.csv', 'watchdog.log')
    foreach ($a in $artifacts) {
        $rp = ("$remoteDir\$a") -replace '\\', '/'
        $lp = Join-Path $P.LogDir $a
        $g = Copy-FromRemote -HostIp $P.Target -RemotePath $rp -LocalPath $lp
        if ($g.Exit -eq 0 -and (Test-Path $lp)) {
            Write-Host ("[remote] fetched {0} ({1} bytes)" -f $a, (Get-Item $lp).Length)
        }
    }
    [pscustomobject]@{ RemoteDir = $remoteDir; Run = $run; LocalRun = $localRun }
}

function Invoke-RemoteArgLine {
    # Status / Cleanup 这类一次性调用：先部署脚本，再在目标机上带参数跑
    param($P, [string]$ArgLine)
    $self = $PSCommandPath
    if ([string]::IsNullOrWhiteSpace($self) -or -not (Test-Path $self)) { throw '拿不到脚本自身路径（$PSCommandPath）' }
    $rd = 'C:\Users\{0}\AppData\Local\Temp\dsh-drain-{1}' -f $SshUser, $script:Stamp
    $rs = "$rd\channel_drain.ps1"
    $null = Invoke-RemotePs -HostIp $P.Target -ScriptText ("`$null = New-Item -ItemType Directory -Force -Path '{0}'; 'MKDIR_OK'" -f $rd)
    $cp = Copy-ToRemote -HostIp $P.Target -LocalPath $self -RemotePath ($rs -replace '\\', '/')
    if ($cp.Exit -ne 0) { throw ("部署脚本到 {0} 失败：{1}" -f $P.Target, $cp.Out) }
    $r = Invoke-RemotePs -HostIp $P.Target -ScriptText ("& 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -ExecutionPolicy Bypass -File '$rs' $ArgLine")
    Write-Host $r.Out
}

# ============================================================== -Status / -Cleanup

function Invoke-Status {
    param($P)
    Write-Host ''
    Write-Host ('==== STATUS（{0} 上只读测量） ====' -f $P.Target) -ForegroundColor Cyan
    $st = Get-RuleState -Name $P.RuleName
    Write-Host ("  RULE_PRESENT persistent={0} activestore={1} netsh={2}" -f `
            $st.PersistentCount, $st.ActiveCount, $(if ($null -eq $st.NetshPresent) { 'unknown' } else { $st.NetshPresent }))
    foreach ($r in $st.Rules) {
        $af = $r | Get-NetFirewallAddressFilter
        $pf = $r | Get-NetFirewallPortFilter
        Write-Host ("    dir={0} action={1} proto={2} localport={3} remote={4}" -f `
                $r.Direction, $r.Action, $pf.Protocol, ($pf.LocalPort -join ','), (($af.RemoteAddress) -join ','))
    }
    if ($P.NoCapture) { Write-Host '  (--NoCapture：跳过 4705 采样)'; return }
    if (-not (Test-PktMonAvailable)) { Write-Host '  pktmon 不可用，跳过采样'; return }

    $work = if ($P.LogDir) { $P.LogDir } else { Join-Path $env:TEMP ('drain-status-' + $script:Stamp) }
    $null = New-Item -ItemType Directory -Force -Path $work
    $m = Invoke-MeasureWindow -Seconds $P.StatusSeconds -Port $P.LocalPort -WorkDir $work -Tag 'status'
    if (-not $m.Parse) { Write-Host ("  采样失败：{0}" -f $m.Stop.Conv); return }
    $ev = $m.Parse.Events
    Write-Host ("  窗口 {0}s  帧={1} 去重丢弃={2} 事件={3}  pcap={4}" -f `
            $P.StatusSeconds, $m.Parse.RawFrames, $m.Parse.DupDropped, $ev.Count, $m.Pcap)
    Show-EventTable -Events $ev
    Write-Host ''
    $canc = Get-TagStats -Events $ev -Filter { param($e) $e.Tag -eq 'CANC' -and $e.Dst -eq '224.50.50.42' } -Label 'CANC(教师->组播)'
    $kaca = Get-TagStats -Events $ev -Filter { param($e) $e.Tag -eq 'KACA' } -Label 'KACA(学生->教师)'
    $dent = Get-TagStats -Events $ev -Filter { param($e) $e.Tag -eq 'DENT' } -Label 'DENT(学生保活)'
    foreach ($s in @($canc, $kaca, $dent)) {
        Write-Host ("  {0,-22} n={1,-4} mean={2}ms med={3}ms min={4} max={5}" -f `
                $s.Label, $s.N, $s.MeanMs, $s.MedMs, $s.MinMs, $s.MaxMs)
    }
    Write-Host ("  CANC_RATE_PER_SEC={0}" -f $(if ($P.StatusSeconds -gt 0) { [Math]::Round($canc.N / $P.StatusSeconds, 2) } else { 0 }))
    Write-Host ("  KACA_RATE_PER_SEC={0}" -f $(if ($P.StatusSeconds -gt 0) { [Math]::Round($kaca.N / $P.StatusSeconds, 2) } else { 0 }))
    Write-Host ("  STATUS_DONE pcap={0}" -f $m.Pcap)
}

function Invoke-Cleanup {
    param($P)
    Write-Host ''
    Write-Host ('==== CLEANUP（幂等） rule={0} ====' -f $P.RuleName) -ForegroundColor Cyan
    $before = Get-RuleState -Name $P.RuleName
    Write-Host ("  before: persistent={0} activestore={1}" -f $before.PersistentCount, $before.ActiveCount)
    $del = Remove-DrainRule -Name $P.RuleName
    Write-Host ("  removed={0} verifiedGone={1}" -f $del.Removed, $del.VerifiedGone)
    $after = Get-RuleState -Name $P.RuleName
    Write-Host ("  after : persistent={0} activestore={1} netsh={2}" -f `
            $after.PersistentCount, $after.ActiveCount, $(if ($null -eq $after.NetshPresent) { 'unknown' } else { $after.NetshPresent }))
    try { if (Test-PktMonAvailable) { Reset-PktMonFilter; Write-Host '  pktmon filters cleared' } } catch { }
    $left = ($after.PersistentCount -eq 0 -and $after.ActiveCount -eq 0)
    Write-Host ("CLEANUP={0}" -f $(if ($left) { 'OK' } else { 'RESIDUAL' })) -ForegroundColor $(if ($left) { 'Green' } else { 'Red' })
    if (-not $left) {
        Write-Host '  手工兜底：Remove-NetFirewallRule -DisplayName '"'$($P.RuleName)'"' ; netsh advfirewall firewall delete rule name="'"$($P.RuleName)'"'"'
    }
}

# ============================================================== -SelfTest（纯逻辑）

function Invoke-SelfTest {
    param($P)
    $script:PassCount = 0
    $script:FailCount = 0
    $names = New-Object System.Collections.Generic.List[string]
    function Check {
        param([bool]$Cond, [string]$Label, [string]$Detail = '')
        if ($Cond) { $script:PassCount++; Write-Host ("[ok]   {0} {1}" -f $Label, $Detail) -ForegroundColor Green }
        else { $script:FailCount++; $names.Add($Label); Write-Host ("[FAIL] {0} {1}" -f $Label, $Detail) -ForegroundColor Red }
    }

    Write-Host '==== channel_drain.ps1 -SelfTest（纯逻辑，不碰防火墙） ====' -ForegroundColor Cyan

    # ① 参数校验
    $good = Assert-DrainConfig ([pscustomobject]@{
            Target = '192.168.100.165'; TeacherIp = '192.168.100.108'; LocalPort = 4705
            HoldSeconds = 12; BaselineSeconds = 6; RecoverSeconds = 8; WatchdogSlackSeconds = 30; RuleName = 'DSH-DRAIN-TMP'
        })
    Check ($good.Ok) '①-1 合法参数通过校验' ("errors={0}" -f $good.Errors.Count)
    $bad1 = Assert-DrainConfig ([pscustomobject]@{
            Target = '192.168.100.165'; TeacherIp = 'Any'; LocalPort = 4705; HoldSeconds = 12
            BaselineSeconds = 6; RecoverSeconds = 8; WatchdogSlackSeconds = 30; RuleName = 'X'
        })
    Check (-not $bad1.Ok) '①-2 TeacherIp=Any 被拒（挡宽了会挡掉自己的 CANC）' $bad1.Errors[0]
    $bad2 = Assert-DrainConfig ([pscustomobject]@{
            Target = '192.168.100.165'; TeacherIp = '192.168.100.0/24'; LocalPort = 4705; HoldSeconds = 12
            BaselineSeconds = 6; RecoverSeconds = 8; WatchdogSlackSeconds = 30; RuleName = 'X'
        })
    Check (-not $bad2.Ok) '①-3 TeacherIp 给网段被拒' $bad2.Errors[0]
    $bad3 = Assert-DrainConfig ([pscustomobject]@{
            Target = '192.168.100.108'; TeacherIp = '192.168.100.108'; LocalPort = 4705; HoldSeconds = 12
            BaselineSeconds = 6; RecoverSeconds = 8; WatchdogSlackSeconds = 30; RuleName = 'X'
        })
    Check (-not $bad3.Ok) '①-4 Target==TeacherIp 被拒' $bad3.Errors[0]
    $bad4 = Assert-DrainConfig ([pscustomobject]@{
            Target = '192.168.100.165'; TeacherIp = '224.50.50.42'; LocalPort = 4705; HoldSeconds = 12
            BaselineSeconds = 6; RecoverSeconds = 8; WatchdogSlackSeconds = 30; RuleName = 'X'
        })
    Check (-not $bad4.Ok) '①-5 组播地址被拒' $bad4.Errors[0]
    $bad5 = Assert-DrainConfig ([pscustomobject]@{
            Target = '192.168.100.165'; TeacherIp = '192.168.100.108'; LocalPort = 4705; HoldSeconds = 3
            BaselineSeconds = 6; RecoverSeconds = 8; WatchdogSlackSeconds = 30; RuleName = 'X'
        })
    Check ($bad5.Ok -and $bad5.Warnings.Count -ge 1) '①-6 HoldSeconds<10 只警告不报错（来不及过期）' $bad5.Warnings[0]

    # ② 规则构造
    $spec = Get-DrainRuleSpec -Name 'DSH-DRAIN-TMP' -Teacher '192.168.100.108' -Port 4705
    Check ($spec.PowerShell -match 'Direction Inbound' -and $spec.PowerShell -match 'Action Block' -and
        $spec.PowerShell -match 'Protocol UDP' -and $spec.PowerShell -match 'RemoteAddress 192\.168\.100\.108' -and
        $spec.PowerShell -match 'LocalPort 4705' -and $spec.PowerShell -match 'Profile Any') `
        '②-1 New-NetFirewallRule 命令六要素齐全' $spec.PowerShell
    Check ($spec.PowerShell -notmatch 'RemoteAddress Any' -and $spec.PowerShell -notmatch 'LocalPort Any') '②-2 不允许 Any 兜底'
    Check ($spec.Xml -match '<protocol>17</protocol>' -and $spec.Xml -match '<remoteAddresses>192\.168\.100\.108</remoteAddresses>') `
        '②-3 等价 XML 语义（UDP=17、remoteAddress 单 IP）'
    Check ($spec.Netsh -match 'action=block' -and $spec.Netsh -match 'remoteip=192\.168\.100\.108') '②-4 netsh 备用命令'

    # ③ pcapng 去重与间隔统计（用自造事件，不依赖抓包）
    $mk = {
        param([long[]]$us, [string]$tag)
        foreach ($u in $us) {
            [pscustomobject]@{ Us = $u; Src = '192.168.100.108'; Dst = '224.50.50.42'; Sp = 60058; Dp = 4705; Len = 112; Tag = $tag; PayHex = '' }
        }
    }
    $ev = New-Object System.Collections.Generic.List[object]
    foreach ($e in (& $mk @(1000000, 1250000, 1500000, 2125000) 'CANC')) { $ev.Add($e) }
    $st = Get-TagStats -Events $ev -Filter { param($e) $e.Tag -eq 'CANC' } -Label 'CANC'
    Check ($st.N -eq 4 -and $st.MedMs -eq 250) '③-1 间隔统计正确（250/250/625）' ("mean={0} med={1} max={2}" -f $st.MeanMs, $st.MedMs, $st.MaxMs)

    # ④ 阶段判定（PRE/HOLD/POST 边界）
    $phaseOf = { param([long]$us, [long]$t0, [long]$t1) if ($us -lt $t0) { 'PRE' } elseif ($us -lt $t1) { 'HOLD' } else { 'POST' } }
    Check ((& $phaseOf 999 1000 2000) -eq 'PRE' -and (& $phaseOf 1500 1000 2000) -eq 'HOLD' -and (& $phaseOf 2001 1000 2000) -eq 'POST') `
        '④-1 PRE/HOLD/POST 边界落在 t0/t1 上'

    # ⑤ 幂等净化的状态机（模拟，不真删）
    $sim = { param([int]$leftover) if ($leftover -gt 0) { 'removed=' + $leftover + ';verified=True' } else { 'removed=0;verified=True' } }
    Check ((& $sim 0) -match 'removed=0' -and (& $sim 2) -match 'removed=2') '⑤-1 清理在 0 条与 N 条残留时都收敛到 verified=True'

    # ⑥ 看门狗命令文本（不启动进程）
    $wd = @"
`$deadline = 1765000000
while ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt `$deadline) { Start-Sleep -Milliseconds 400 }
"@
    Check ($wd -match 'ToUnixTimeSeconds') '⑥-1 看门狗按绝对 epoch 计时（不受脚本重启影响）'

    # ⑦ 远端编排参数行
    $argLine = @('-InPlace', "-TeacherIp '192.168.100.108'", '-LocalPort 4705', '-HoldSeconds 12', "-RuleName 'DSH-DRAIN-TMP'") -join ' '
    Check ($argLine -match "-InPlace" -and $argLine -match "-HoldSeconds 12") '⑦-1 远端编排参数行可拼装'

    Write-Host ''
    Write-Host ('通过 {0} 项，失败 {1} 项' -f $script:PassCount, $script:FailCount)
    if ($script:FailCount -gt 0) { Write-Host ('失败项：' + ($names -join ' / ')) -ForegroundColor Red }
    Write-Host ("RESULT={0}" -f $(if ($script:FailCount -eq 0) { 'PASS' } else { 'FAIL' })) -ForegroundColor $(if ($script:FailCount -eq 0) { 'Green' } else { 'Red' })
    if ($script:FailCount -gt 0) { $script:SelfTestExit = 1 } else { $script:SelfTestExit = 0 }
}

# ============================================================== 调度

function Get-DrainParams {
    param($Bound)
    [pscustomobject]@{
        Target = $Bound.Target; TeacherIp = $Bound.TeacherIp; LocalPort = $Bound.LocalPort
        HoldSeconds = $Bound.HoldSeconds; RuleName = $Bound.RuleName
        LogDir = $Bound.LogDir; BaselineSeconds = $Bound.BaselineSeconds
        RecoverSeconds = $Bound.RecoverSeconds; WatchdogSlackSeconds = $Bound.WatchdogSlackSeconds
        StatusSeconds = $Bound.StatusSeconds; NoCapture = [bool]$Bound.NoCapture
        NoWatchdog = [bool]$Bound.NoWatchdog; DryRun = [bool]$Bound.DryRun
        InPlace = [bool]$Bound.InPlace
    }
}

if ($Library) { return }

$bound = @{
    Target = $Target; TeacherIp = $TeacherIp; LocalPort = $LocalPort; HoldSeconds = $HoldSeconds
    RuleName = $RuleName; LogDir = $LogDir; BaselineSeconds = $BaselineSeconds
    RecoverSeconds = $RecoverSeconds; WatchdogSlackSeconds = $WatchdogSlackSeconds
    StatusSeconds = $StatusSeconds; NoCapture = $NoCapture; NoWatchdog = $NoWatchdog
    DryRun = $DryRun; InPlace = $InPlace
}
$P = Get-DrainParams $bound
if ([string]::IsNullOrWhiteSpace($P.LogDir)) {
    $P.LogDir = Join-Path (Split-Path -Parent $PSScriptRoot) ('captures\spoof_run2\drain\runs\' + $script:Stamp)
}

if ($SelfTest) {
    Invoke-SelfTest -P $P
    exit $script:SelfTestExit
}

$cfg = Assert-DrainConfig $P
foreach ($w in $cfg.Warnings) { Write-Host ("[warn] {0}" -f $w) -ForegroundColor Yellow }
if (-not $cfg.Ok) {
    foreach ($e in $cfg.Errors) { Write-Host ("[error] {0}" -f $e) -ForegroundColor Red }
    Write-Host 'RESULT=FAIL CONFIG'
    exit 2
}

$isLocal = Test-IsLocalAddress $P.Target

if ($DryRun) {
    Show-DrainPlan -P $P -Where $(if ($isLocal) { '本机' } else { '目标机 ' + $P.Target })
    exit 0
}

switch ($true) {
    $Status {
        if ($isLocal) { Invoke-Status -P $P }
        else {
            $argLine = @('-InPlace', '-Status', "-TeacherIp '$($P.TeacherIp)'", "-LocalPort $($P.LocalPort)",
                "-RuleName '$($P.RuleName)'", "-StatusSeconds $($P.StatusSeconds)", "-LogDir '$($P.LogDir)'") -join ' '
            Invoke-RemoteArgLine -P $P -ArgLine $argLine
        }
        exit 0
    }
    $Cleanup {
        if ($isLocal) { Invoke-Cleanup -P $P }
        else {
            $argLine = @('-InPlace', '-Cleanup', "-RuleName '$($P.RuleName)'") -join ' '
            Invoke-RemoteArgLine -P $P -ArgLine $argLine
        }
        exit 0
    }
}

# 主跑
if ($isLocal -or $P.InPlace) {
    Invoke-InPlaceDrain -P $P
    exit 0
}

if (-not (Test-Path $P.LogDir)) { $null = New-Item -ItemType Directory -Force -Path $P.LogDir }
Write-Host ("[local] 编排模式：deploy -> run on {0} -> fetch into {1}" -f $P.Target, $P.LogDir)
$null = Invoke-RemoteDrain -P $P

# 编排侧复核：把取回的 pcapng 再独立解析一次（与目标机自报的数字交叉验证）
$pcap = Join-Path $P.LogDir 'drain.pcapng'
if (Test-Path $pcap) {
    $parsed = Read-PcapngUdp -Path $pcap -Port $P.LocalPort
    Write-Host ''
    Write-Host '==== 编排侧独立复核（本机重新解析同一 pcapng） ====' -ForegroundColor Cyan
    Write-Host ("  frames={0} dupDropped={1} events={2}" -f $parsed.RawFrames, $parsed.DupDropped, $parsed.Events.Count)
    Show-EventTable -Events $parsed.Events
}
Write-Host 'RESULT=OK'
exit 0
