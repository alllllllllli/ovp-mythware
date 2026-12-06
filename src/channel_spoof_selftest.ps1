<#
.SYNOPSIS
    channel_spoof.ps1 的自检脚本（Windows PowerShell 5.1，无外部依赖，中文需 UTF-8 with BOM）。

.DESCRIPTION
    六项自检，逐项打印 [ok]/[FAIL]，最后给 RESULT=PASS/FAIL 与退出码（0/1）：

      ① 三模板逐字节：跑 `channel_spoof.ps1 -SelfTest`，把打印出来的 CANC/KACA/WACA
         三段 hex 与本脚本里**独立抄写**的抓包原文比对（112/32/36 字节）。
      ② 变异负例：dot-source 主脚本（-Library）后自己组包，故意改坏 IP 末字节 / 通道号 /
         名称字符，必须 PASS=false，且首个差异偏移分别等于 35(0x23) / 32(0x20) / 45(0x2D)。
         这条是「比对器本身没瞎」的反证——没有它，①的一致毫无意义。
      ③ 干跑：`-DryRun` 必须 exit 0、打印 CANC-HEX（224 个 hex 字符）与 DRYRUN=NOSEND、
         **不创建日志文件**，并且在目标端口上真的一个包都收不到。
      ④ 降级：`-ListenPort 0` → LISTEN=nolisten 且照发；端口被别的 socket 占着 →
         BIND-FAILED + LISTEN=degraded，仍然 exit 0 并继续发包。
      ⑤ 单播 CSV：`-UnicastTarget` 跑 1 秒，CSV 表头必须是
         `Time,Kind,Peer,Length,Guid,Channel,Note`，行必须是 TX_CANC、长度 112、
         Peer=目标、Channel=1，且真实收到的包数 ≥ CSV 行数。
      ⑥ 回环握手：本机开「学生」socket 收 CANC → 用它的 GUID 冒充学生发 KACA 到
         主脚本的监听端口 → 必须收到 WACA：GUID 回显一致、+0x1C=教师 IP、+0x20=通道号；
         CSV 里必须同时出现 RX_KACA 与 TX_WACA。

    另加一条边角检查 ⑦：`-MulticastInterface` 给一个本机不存在的地址时，
    要么 MCAST=on（setsockopt 接受），要么 MCAST-IFACE-FAILED，进程都不许炸，单播照发。

    纪律：全程只碰本机回环（127.0.0.1）与临时目录；不连远端、不发组播、不改注册表。
    产物落在 $env:TEMP\channel_spoof_selftest_<时间戳>\，结尾打印该目录以便取证。

.EXAMPLE
    .\channel_spoof_selftest.ps1
#>
[CmdletBinding()]
param(
    # 主脚本路径，默认同目录下的 channel_spoof.ps1
    [string]$MainPath = ''
)

$ErrorActionPreference = 'Stop'

$script:PassCount = 0
$script:FailCount = 0
$script:FailNames = @()

function Check {
    param([bool]$Cond, [string]$Label, [string]$Detail = '')
    if ($Cond) {
        $script:PassCount++
        if ($Detail -ne '') { Write-Host ("[ok]   {0} —— {1}" -f $Label, $Detail) -ForegroundColor Green }
        else { Write-Host ("[ok]   {0}" -f $Label) -ForegroundColor Green }
    } else {
        $script:FailCount++
        $script:FailNames += $Label
        if ($Detail -ne '') { Write-Host ("[FAIL] {0} —— {1}" -f $Label, $Detail) -ForegroundColor Red }
        else { Write-Host ("[FAIL] {0}" -f $Label) -ForegroundColor Red }
    }
}

function Quote-Arg {
    param([string]$s)
    if ($s -match '[\s"]') { return '"' + ($s -replace '"', '\"') + '"' }
    return $s
}

# 起一个子进程跑主脚本：stdout/stderr 异步读，避免管道写满互锁；ExitCode 可靠。
function Invoke-Child {
    param([string[]]$ChildArgs, [int]$TimeoutMs = 30000)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName  = (Get-Process -Id $PID).Path
    if ([string]::IsNullOrWhiteSpace($psi.FileName)) { $psi.FileName = 'powershell.exe' }
    $all = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:MainPath) + $ChildArgs
    $psi.Arguments = (($all | ForEach-Object { Quote-Arg $_ }) -join ' ')
    $psi.UseShellExecute        = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::Default
    $psi.StandardErrorEncoding  = [System.Text.Encoding]::Default
    $psi.CreateNoWindow         = $true
    $psi.WorkingDirectory       = Split-Path -Parent $script:MainPath

    $pr = New-Object System.Diagnostics.Process
    $pr.StartInfo = $psi
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    [void]$pr.Start()
    $tOut = $pr.StandardOutput.ReadToEndAsync()
    $tErr = $pr.StandardError.ReadToEndAsync()
    $exited = $pr.WaitForExit($TimeoutMs)
    if (-not $exited) {
        try { $pr.Kill() } catch { }
        Write-Host ("[warn] 子进程超时 {0} ms，已 Kill：{1}" -f $TimeoutMs, $psi.Arguments) -ForegroundColor Yellow
    }
    $sw.Stop()
    $out = ''
    $err = ''
    try { $out = $tOut.Result } catch { }
    try { $err = $tErr.Result } catch { }
    $code = -1
    try { $code = $pr.ExitCode } catch { }
    return [pscustomobject]@{
        Exit = $code
        Out  = $out
        Err  = $err
        Args = $psi.Arguments
        Ms   = $sw.ElapsedMilliseconds
    }
}

# 绑一个回环 UDP 接收器（端口由系统分配），用来数「到底有没有包发过来」
function New-TestListener {
    param([string]$Ip = '127.0.0.1')
    $u = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($Ip), 0))
    $u.Client.ReceiveTimeout = 3000
    return $u
}

function Get-ListenerPort {
    param($Listener)
    return ([System.Net.IPEndPoint]$Listener.Client.LocalEndPoint).Port
}

function Receive-All {
    param($Listener, [int]$Max = 64)
    $list = @()
    try {
        while ($list.Count -lt $Max) {
            if ($Listener.Available -le 0) { break }
            $ep = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
            $d = $Listener.Receive([ref]$ep)
            $list += [pscustomobject]@{ Bytes = $d; From = $ep }
        }
    } catch { }
    return $list
}

function ConvertTo-HexStr {
    param([byte[]]$Bytes)
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $Bytes) { [void]$sb.Append($b.ToString('x2')) }
    return $sb.ToString()
}

function Get-KeyedHex {
    param([string]$Text, [string]$Key)
    foreach ($line in ($Text -split "`r?`n")) {
        $t = $line.Trim()
        if ($t.StartsWith($Key + '=')) { return $t.Substring($Key.Length + 1).Trim() }
    }
    return ''
}

# ================================================================ 准备

if ([string]::IsNullOrWhiteSpace($MainPath)) {
    $MainPath = Join-Path $PSScriptRoot 'channel_spoof.ps1'
}
if (-not (Test-Path $MainPath)) { throw "找不到主脚本：$MainPath" }
$script:MainPath = (Resolve-Path $MainPath).Path

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$work  = Join-Path $env:TEMP ('channel_spoof_selftest_' + $stamp)
[void][System.IO.Directory]::CreateDirectory($work)

Write-Host ''
Write-Host '======== channel_spoof.ps1 自检 ========' -ForegroundColor Cyan
Write-Host ("[info] 主脚本 = {0}" -f $script:MainPath)
Write-Host ("[info] 工作目录 = {0}" -f $work)
Write-Host ''

# 抓包原文（独立抄写，用于和主脚本构造出来的字节比）
$GUID_HEX = '196d6af9295bb946ab958a143ecddc26'
$REF_CANC = (
    '43414e43' + '00000100' + '54000000' + $GUID_HEX +
    '01000400' + 'c0a8646c' + '01000000' + '01000000' +
    '6a00730000000000' + '1b000000' +
    '08000000' + '50000000' + '3c000000' +
    '32003000320035003100300031000000' + ('00' * 28)
)
$REF_KACA = '4b414341' + '00000100' + '04000000' + $GUID_HEX + 'c0a864c6'
$REF_WACA = '57414341' + '00000100' + '08000000' + $GUID_HEX + 'c0a8646c' + '01000000'

Check ($REF_CANC.Length -eq 224) '基准 hex 自洽：CANC 224 个字符（112 B）' ("实际 {0}" -f $REF_CANC.Length)
Check ($REF_KACA.Length -eq 64)  '基准 hex 自洽：KACA 64 个字符（32 B）'  ("实际 {0}" -f $REF_KACA.Length)
Check ($REF_WACA.Length -eq 72)  '基准 hex 自洽：WACA 72 个字符（36 B）'  ("实际 {0}" -f $REF_WACA.Length)

# ================================================================ ① 三模板逐字节

Write-Host ''
Write-Host '[①] 三模板逐字节（子进程 -SelfTest）' -ForegroundColor Cyan
$r1 = Invoke-Child @('-SelfTest')
Check ($r1.Exit -eq 0) '①-1 -SelfTest 退出码为 0' ("exit={0} 用时 {1} ms" -f $r1.Exit, $r1.Ms)
Check ($r1.Out -match 'SELFTEST=PASS') '①-2 stdout 里有 SELFTEST=PASS'

$cancHex = Get-KeyedHex $r1.Out 'CANC-HEX'
$kacaHex = Get-KeyedHex $r1.Out 'KACA-HEX'
$wacaHex = Get-KeyedHex $r1.Out 'WACA-HEX'
Check ($cancHex -eq $REF_CANC) '①-3 CANC 与抓包原文逐字节一致（112 B）' ("取到 {0} 字符" -f $cancHex.Length)
Check ($kacaHex -eq $REF_KACA) '①-4 KACA 与抓包原文逐字节一致（32 B）'  ("取到 {0} 字符" -f $kacaHex.Length)
Check ($wacaHex -eq $REF_WACA) '①-5 WACA（KACA 的期望应答）逐字节一致（36 B）' ("取到 {0} 字符" -f $wacaHex.Length)
Check ([string]::IsNullOrWhiteSpace($r1.Err)) '①-6 stderr 为空' (($r1.Err -replace "\s+", ' '))

# ================================================================ ② 变异负例

Write-Host ''
Write-Host '[②] 变异负例：比对器必须报出首个差异偏移' -ForegroundColor Cyan

# dot-source 主脚本（-Library：只定义函数与模板，不跑主流程）
. $script:MainPath -Library

$gB = ConvertFrom-WireGuid '196d6af9-295b-b946-ab95-8a143ecddc26'
$tip = ConvertTo-Ipv4Bytes '192.168.100.108'
$sip = ConvertTo-Ipv4Bytes '192.168.100.198'

$cancOk  = New-CancPacket -GuidBytes $gB -TeacherIpBytes $tip -ChannelId 1 -Name 'js'
$resOk   = Test-PacketBytes -Actual $cancOk -ExpectedHex $REF_CANC
Check ($resOk.Pass) '②-1 正例（模板原值）判 PASS' ("offset={0}" -f $resOk.Offset)

$badIp   = New-CancPacket -GuidBytes $gB -TeacherIpBytes (ConvertTo-Ipv4Bytes '192.168.100.109') -ChannelId 1 -Name 'js'
$resIp   = Test-PacketBytes -Actual $badIp -ExpectedHex $REF_CANC
Check ((-not $resIp.Pass) -and $resIp.Offset -eq 35) '②-2 改 IP 末字节 → FAIL 且首个差异偏移 = 35 (0x23)' `
    ("Pass={0} offset={1} mine={2} ref={3}" -f $resIp.Pass, $resIp.Offset, $resIp.Mine, $resIp.Ref)

$badCh   = New-WacaPacket -GuidBytes $gB -TeacherIpBytes $tip -ChannelId 2
$resCh   = Test-PacketBytes -Actual $badCh -ExpectedHex $REF_WACA
Check ((-not $resCh.Pass) -and $resCh.Offset -eq 32) '②-3 改通道号 → FAIL 且首个差异偏移 = 32 (0x20)' `
    ("Pass={0} offset={1} mine={2} ref={3}" -f $resCh.Pass, $resCh.Offset, $resCh.Mine, $resCh.Ref)

$badNm   = New-CancPacket -GuidBytes $gB -TeacherIpBytes $tip -ChannelId 1 -Name 'jz'
$resNm   = Test-PacketBytes -Actual $badNm -ExpectedHex $REF_CANC
# 名称是 UTF-16LE：'j' 在 0x2C、's' 在 0x2E（0x2D 是 'j' 的高位 0x00），所以首个差异是 46 而不是 45
Check ((-not $resNm.Pass) -and $resNm.Offset -eq 46) '②-4 改名称字符 → FAIL 且首个差异偏移 = 46 (0x2E)' `
    ("Pass={0} offset={1} mine={2} ref={3}" -f $resNm.Pass, $resNm.Offset, $resNm.Mine, $resNm.Ref)

$longNm  = New-CancPacket -GuidBytes $gB -TeacherIpBytes $tip -ChannelId 1 -Name 'abcd'
$resLong = Test-PacketBytes -Actual $longNm -ExpectedHex $REF_CANC
Check ((-not $resLong.Pass) -and $resLong.Offset -le 31) '②-5 名称加长 → +0x1C 头先变（假设 A1 的位域行为）' `
    ("Pass={0} offset={1}" -f $resLong.Pass, $resLong.Offset)

Check ($cancOk.Length -eq 112 -and (ConvertTo-HexStr $badNm).Length -eq 224) '②-6 组包长度恒定 112 B（改字段不改长度）'

# ================================================================ ③ 干跑

Write-Host ''
Write-Host '[③] 干跑：不发包、不建日志' -ForegroundColor Cyan

$dryLog = Join-Path $work 'dryrun_must_not_exist.csv'
$dryRecv = New-TestListener
$dryPort = Get-ListenerPort $dryRecv
$r3 = Invoke-Child @('-DryRun', '-AdvertiseIp', '192.168.100.108',
                     '-UnicastTarget', '127.0.0.1', '-UnicastPort', "$dryPort",
                     '-ListenPort', "$dryPort", '-LogPath', $dryLog)
Start-Sleep -Milliseconds 400
$dryGot = @(Receive-All $dryRecv)
$dryRecv.Close()

Check ($r3.Exit -eq 0) '③-1 -DryRun 退出码为 0' ("exit={0} 用时 {1} ms" -f $r3.Exit, $r3.Ms)
Check ($r3.Out -match 'DRYRUN=NOSEND') '③-2 stdout 里有 DRYRUN=NOSEND'
$dryHex = Get-KeyedHex $r3.Out 'CANC-HEX'
Check ($dryHex.Length -eq 224) '③-3 打印了完整 CANC hex（224 字符）' ("取到 {0} 字符" -f $dryHex.Length)
Check (-not (Test-Path $dryLog)) '③-4 干跑没有创建日志文件' $dryLog
Check ($dryGot.Count -eq 0) '③-5 目标端口上确实一个包都没收到' ("收到 {0} 个" -f $dryGot.Count)
Check ($r3.Out -match '112 字节 CANC') '③-6 打印了 hex dump（含「112 字节 CANC」行）'

# ================================================================ ④ 降级

Write-Host ''
Write-Host '[④] 绑定降级：-ListenPort 0 / 端口被占' -ForegroundColor Cyan

# ④-a ListenPort 0 = 不监听，只发
$r4aRecv = New-TestListener
$p4a = Get-ListenerPort $r4aRecv
$r4a = Invoke-Child @('-AdvertiseIp', '127.0.0.1', '-UnicastTarget', '127.0.0.1',
                      '-UnicastPort', "$p4a", '-ListenPort', '0', '-Seconds', '1', '-IntervalMs', '200',
                      '-LogPath', (Join-Path $work 'l0.csv'))
Start-Sleep -Milliseconds 300
$got4a = @(Receive-All $r4aRecv)
$r4aRecv.Close()
Check ($r4a.Exit -eq 0) '④-1a -ListenPort 0 退出码为 0' ("exit={0}" -f $r4a.Exit)
Check ($r4a.Out -match 'LISTEN=nolisten') '④-1b 打印 LISTEN=nolisten' ''
Check ($got4a.Count -ge 1) '④-1c 不监听也照发 CANC' ("收到 {0} 个包" -f $got4a.Count)

# ④-b 端口被占 → BIND-FAILED + 只发 + exit 0
$blocker = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0))
$blockPort = ([System.Net.IPEndPoint]$blocker.Client.LocalEndPoint).Port
$r4bRecv = New-TestListener
$p4b = Get-ListenerPort $r4bRecv
$r4b = Invoke-Child @('-AdvertiseIp', '127.0.0.1', '-UnicastTarget', '127.0.0.1',
                      '-UnicastPort', "$p4b", '-ListenPort', "$blockPort", '-Seconds', '1', '-IntervalMs', '200',
                      '-LogPath', (Join-Path $work 'occupied.csv'))
Start-Sleep -Milliseconds 300
$got4b = @(Receive-All $r4bRecv)
$r4bRecv.Close()
try { $blocker.Close() } catch { }
Check ($r4b.Exit -eq 0) ('④-2a 端口被占时退出码仍为 0（占位端口 {0}）' -f $blockPort) ("exit={0}" -f $r4b.Exit)
Check ($r4b.Out -match 'BIND-FAILED') '④-2b 打印 BIND-FAILED' ''
Check ($r4b.Out -match 'LISTEN=degraded') '④-2c 打印 LISTEN=degraded' ''
Check ($got4b.Count -ge 1) '④-2d 降级后仍继续发 CANC' ("收到 {0} 个包" -f $got4b.Count)

# ================================================================ ⑤ 单播 CSV

Write-Host ''
Write-Host '[⑤] -UnicastTarget 的 CSV 记录' -ForegroundColor Cyan

$csvPath = Join-Path $work 'unicast.csv'
$r5Recv = New-TestListener
$p5 = Get-ListenerPort $r5Recv
$r5 = Invoke-Child @('-AdvertiseIp', '127.0.0.1', '-UnicastTarget', '127.0.0.1',
                     '-UnicastPort', "$p5", '-ListenPort', '0', '-Seconds', '1', '-IntervalMs', '200',
                     '-LogPath', $csvPath)
Start-Sleep -Milliseconds 300
$got5 = @(Receive-All $r5Recv)
$r5Recv.Close()

Check ($r5.Exit -eq 0) '⑤-1 退出码为 0' ("exit={0}" -f $r5.Exit)
Check (Test-Path $csvPath) '⑤-2 CSV 已创建' $csvPath
if (Test-Path $csvPath) {
    $first = (Get-Content $csvPath -Encoding UTF8 -TotalCount 1)
    Check ($first -eq 'Time,Kind,Peer,Length,Guid,Channel,Note') '⑤-3 表头正确' $first
    $rows = @(Import-Csv $csvPath -Encoding UTF8)
    Check ($rows.Count -ge 3) '⑤-4 CSV 行数 ≥ 3' ("{0} 行 / 实际收到 {1} 包" -f $rows.Count, $got5.Count)
    $allTx = @($rows | Where-Object { $_.Kind -eq 'TX_CANC' })
    Check ($allTx.Count -eq $rows.Count) '⑤-5 全是 TX_CANC 行' ("TX_CANC={0} 总行={1}" -f $allTx.Count, $rows.Count)
    $peerOk = @($allTx | Where-Object { $_.Peer -eq ('127.0.0.1:{0}' -f $p5) }).Count
    Check ($peerOk -eq $allTx.Count) '⑤-6 Peer 全是单播目标' ("命中 {0}/{1}" -f $peerOk, $allTx.Count)
    $lenOk = @($allTx | Where-Object { $_.Length -eq '112' }).Count
    Check ($lenOk -eq $allTx.Count) '⑤-7 Length 全是 112' ("命中 {0}/{1}" -f $lenOk, $allTx.Count)
    $chOk = @($allTx | Where-Object { $_.Channel -eq '1' }).Count
    Check ($chOk -eq $allTx.Count) '⑤-8 Channel 全是 1' ("命中 {0}/{1}" -f $chOk, $allTx.Count)
    $guidOk = @($allTx | Where-Object { $_.Guid -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' }).Count
    Check ($guidOk -eq $allTx.Count) '⑤-9 Guid 列是 8-4-4-4-12 形式' ("命中 {0}/{1}" -f $guidOk, $allTx.Count)
    Check ($rows.Count -ge $got5.Count) '⑤-10 CSV 行数不小于真实收包数（日志没漏记）' ("CSV={0} 实收={1}" -f $rows.Count, $got5.Count)
} else {
    Check $false '⑤-3..⑤-10 CSV 内容检查（文件缺失，跳过）' ''
}

# ================================================================ ⑥ 回环握手

Write-Host ''
Write-Host '[⑥] 回环握手：CANC → KACA → WACA' -ForegroundColor Cyan

$probe = [System.Net.Sockets.UdpClient]::new([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse('127.0.0.1'), 0))
$tPort = ([System.Net.IPEndPoint]$probe.Client.LocalEndPoint).Port
$probe.Close()

$stu = New-TestListener
$sPort = Get-ListenerPort $stu
$loopLog = Join-Path $work 'loop.csv'

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = (Get-Process -Id $PID).Path
if ([string]::IsNullOrWhiteSpace($psi.FileName)) { $psi.FileName = 'powershell.exe' }
$loopArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $script:MainPath,
              '-AdvertiseIp', '127.0.0.1', '-UnicastTarget', '127.0.0.1', '-UnicastPort', "$sPort",
              '-ListenPort', "$tPort", '-BindIp', '127.0.0.1', '-NoMulticast',
              '-Seconds', '4', '-IntervalMs', '500', '-LogPath', $loopLog)
$psi.Arguments = (($loopArgs | ForEach-Object { Quote-Arg $_ }) -join ' ')
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.StandardOutputEncoding = [System.Text.Encoding]::Default
$psi.StandardErrorEncoding = [System.Text.Encoding]::Default
$psi.CreateNoWindow = $true
$psi.WorkingDirectory = Split-Path -Parent $script:MainPath

$loopPr = New-Object System.Diagnostics.Process
$loopPr.StartInfo = $psi
[void]$loopPr.Start()
$loopOut = $loopPr.StandardOutput.ReadToEndAsync()
$loopErr = $loopPr.StandardError.ReadToEndAsync()

# 1) 收 CANC（超时 5 s）
$cancPkt = $null
$cancFrom = $null
try {
    $ep = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
    $cancPkt = $stu.Receive([ref]$ep)
    $cancFrom = $ep
} catch { }
Check ($null -ne $cancPkt) '⑥-1 收到 CANC' ("from={0}" -f $(if ($cancFrom) { $cancFrom.ToString() } else { '(超时)' }))

$okLen  = ($null -ne $cancPkt) -and ($cancPkt.Length -eq 112)
$okTag  = ($null -ne $cancPkt) -and ($cancPkt.Length -ge 4) -and ([System.Text.Encoding]::ASCII.GetString($cancPkt, 0, 4) -eq 'CANC')
Check ($okLen -and $okTag) '⑥-2 CANC 长度 112 且标签正确' ("len={0}" -f $(if ($cancPkt) { $cancPkt.Length } else { 0 }))

$guidBytes = $null
if ($null -ne $cancPkt -and $cancPkt.Length -ge 28) {
    $guidBytes = New-Object byte[] 16
    [Array]::Copy($cancPkt, 12, $guidBytes, 0, 16)
}
$guidFromCanc = ''
if ($null -ne $guidBytes) { $guidFromCanc = ConvertTo-HexStr $guidBytes }
Check ($guidFromCanc.Length -eq 32 -and $guidFromCanc -ne ('00' * 16)) '⑥-3 CANC 里有非零 16 字节 GUID' $guidFromCanc

$wacaPkt = $null
$wacaFrom = $null
if ($null -ne $guidBytes) {
    $kaca = New-KacaPacket -GuidBytes $guidBytes -ClientIdBytes (ConvertTo-Ipv4Bytes '127.0.0.1')
    $stu.Send($kaca, $kaca.Length, [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse('127.0.0.1'), $tPort)) | Out-Null
    try {
        $ep2 = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
        $wacaPkt = $stu.Receive([ref]$ep2)
        $wacaFrom = $ep2
    } catch { }
}
$stu.Close()

Check ($null -ne $wacaPkt) '⑥-4 收到 WACA（对 KACA 的应答）' ("from={0}" -f $(if ($wacaFrom) { $wacaFrom.ToString() } else { '(超时)' }))
Check (($null -ne $wacaPkt) -and ($wacaPkt.Length -eq 36)) '⑥-5 WACA 长度 36' ("len={0}" -f $(if ($wacaPkt) { $wacaPkt.Length } else { 0 }))
Check (($null -ne $wacaPkt) -and ([System.Text.Encoding]::ASCII.GetString($wacaPkt, 0, 4) -eq 'WACA')) '⑥-6 WACA 标签正确' ''

$wacaGuidHex = ''
if ($null -ne $wacaPkt -and $wacaPkt.Length -ge 28) {
    $wg = New-Object byte[] 16
    [Array]::Copy($wacaPkt, 12, $wg, 0, 16)
    $wacaGuidHex = ConvertTo-HexStr $wg
}
Check ($wacaGuidHex -ne '' -and $wacaGuidHex -eq $guidFromCanc) '⑥-7 WACA 回显 CANC/KACA 的同一个 GUID' ("canc={0} waca={1}" -f $guidFromCanc, $wacaGuidHex)

$wacaIpHex = ''
$wacaChHex = ''
if ($null -ne $wacaPkt -and $wacaPkt.Length -ge 36) {
    $wacaIpHex = ConvertTo-HexStr ([byte[]]$wacaPkt[28..31])
    $wacaChHex = ConvertTo-HexStr ([byte[]]$wacaPkt[32..35])
}
Check ($wacaIpHex -eq '7f000001') '⑥-8 WACA +0x1C = 教师 IP（127.0.0.1）' $wacaIpHex
Check ($wacaChHex -eq '01000000') '⑥-9 WACA +0x20 = 通道号 1' $wacaChHex

$loopExited = $loopPr.WaitForExit(20000)
if (-not $loopExited) { try { $loopPr.Kill() } catch { } }
$loopOutText = ''
$loopErrText = ''
try { $loopOutText = $loopOut.Result } catch { }
try { $loopErrText = $loopErr.Result } catch { }
Check ($loopExited -and $loopPr.ExitCode -eq 0) '⑥-10 主脚本退出码 0' ("exit={0}" -f $(if ($loopExited) { $loopPr.ExitCode } else { 'timeout' }))
Check ([string]::IsNullOrWhiteSpace($loopErrText)) '⑥-11 stderr 为空' (($loopErrText -replace "\s+", ' '))
Check ($loopOutText -match 'LISTEN=ok') '⑥-12 主脚本确认 LISTEN=ok（4705 类端口绑定成功）' ''

if (Test-Path $loopLog) {
    $loopRows = @(Import-Csv $loopLog -Encoding UTF8)
    $kacaRows = @($loopRows | Where-Object { $_.Kind -eq 'RX_KACA' })
    $wacaRows = @($loopRows | Where-Object { $_.Kind -eq 'TX_WACA' })
    Check ($kacaRows.Count -ge 1) '⑥-13 CSV 里有 RX_KACA 行' ("{0} 行" -f $kacaRows.Count)
    Check ($wacaRows.Count -ge 1) '⑥-14 CSV 里有 TX_WACA 行' ("{0} 行" -f $wacaRows.Count)
    # CSV 里的 GUID 是 8-4-4-4-12 文本，包里的 GUID 是 32 个 hex；统一去掉连字符再比
    $kgOk = ($kacaRows.Count -ge 1) -and (($kacaRows[0].Guid -replace '-', '') -eq $guidFromCanc)
    Check ($kgOk) '⑥-15 RX_KACA 行记的是同一个 GUID' ("{0}" -f $(if ($kacaRows.Count -ge 1) { $kacaRows[0].Guid } else { '' }))
    $wgOk = ($wacaRows.Count -ge 1) -and (($wacaRows[0].Guid -replace '-', '') -eq $guidFromCanc) -and ($wacaRows[0].Peer -eq ('127.0.0.1:{0}' -f $sPort))
    Check ($wgOk) '⑥-16 TX_WACA 行的 GUID 与 Peer 都对' ("{0}" -f $(if ($wacaRows.Count -ge 1) { ('guid={0} peer={1} 期望 peer=127.0.0.1:{2}' -f $wacaRows[0].Guid, $wacaRows[0].Peer, $sPort) } else { '' }))
} else {
    Check $false '⑥-13..⑥-16 CSV 内容检查（文件缺失）' ''
}

# ================================================================ ⑦ 边角：坏出口不炸

Write-Host ''
Write-Host '[⑦] 边角：-MulticastInterface 给本机不存在的地址' -ForegroundColor Cyan
# ★ 安全起见把「组播组」换成 127.0.0.1、端口指到本脚本的接收器：
#   即使 setsockopt 被接受、真的走到了 SendTo，报文也只在回环里，不会跑到 224.50.50.42 上。
#   这条同时验证「钉出口失败不许炸进程 + 单播兜底照发」。
$r7Recv = New-TestListener
$p7 = Get-ListenerPort $r7Recv
$r7 = Invoke-Child @('-AdvertiseIp', '127.0.0.1', '-Group', '127.0.0.1', '-Port', "$p7",
                     '-MulticastInterface', '203.0.113.77',
                     '-UnicastTarget', '127.0.0.1', '-UnicastPort', "$p7",
                     '-ListenPort', '0', '-Seconds', '1', '-IntervalMs', '200',
                     '-LogPath', (Join-Path $work 'badiface.csv'))
Start-Sleep -Milliseconds 300
$got7 = @(Receive-All $r7Recv)
$r7Recv.Close()
Check ($r7.Exit -eq 0) '⑦-1 退出码仍为 0（坏出口不当致命错误）' ("exit={0}" -f $r7.Exit)
Check ($r7.Out -match 'IFACE-NOT-LOCAL') '⑦-2 明确告警 IFACE-NOT-LOCAL' ''
$mcastLine = ''
foreach ($ln in ($r7.Out -split "`r?`n")) { if ($ln -match '^MCAST=' -or $ln -match 'MCAST-IFACE-FAILED') { $mcastLine = $ln.Trim() } }
Check ($mcastLine -ne '') '⑦-3 组播状态有明确结论行' $mcastLine
Check ($got7.Count -ge 1) '⑦-4 单播兜底仍然发得出去' ("收到 {0} 个包" -f $got7.Count)

# ⑦-b 正向：给一个本机真实网卡地址，钉出口那一步必须真的走通（MCAST=on），
#      但组播组仍指向 127.0.0.1，所以报文只落在回环，不会真的发到 224.50.50.42。
$localIf = ''
foreach ($ip in (Get-LocalIpv4List)) {
    if ($ip -ne '127.0.0.1' -and $ip -notlike '169.254.*') { $localIf = $ip; break }
}
if ($localIf -ne '') {
    $r7bRecv = New-TestListener
    $p7b = Get-ListenerPort $r7bRecv
    $r7b = Invoke-Child @('-AdvertiseIp', '127.0.0.1', '-Group', '127.0.0.1', '-Port', "$p7b",
                          '-MulticastInterface', $localIf,
                          '-UnicastTarget', '127.0.0.1', '-UnicastPort', "$p7b",
                          '-ListenPort', '0', '-Seconds', '1', '-IntervalMs', '200',
                          '-LogPath', (Join-Path $work 'goodiface.csv'))
    Start-Sleep -Milliseconds 300
    $got7b = @(Receive-All $r7bRecv)
    $r7bRecv.Close()
    Check ($r7b.Exit -eq 0 -and $r7b.Out -match ("MCAST=on\(\[?{0}" -f [regex]::Escape($localIf))) `
        ('⑦-5 真实网卡地址钉出口成功（MCAST=on，出口 {0}）' -f $localIf) `
        ("exit={0}" -f $r7b.Exit)
    Check ($r7b.Out -notmatch 'IFACE-NOT-LOCAL') '⑦-6 本机地址不该报 IFACE-NOT-LOCAL' ''
    Check ($got7b.Count -ge 2) '⑦-7 钉住出口后组播那一拍也发出去了（127.0.0.1 回环计数）' ("收到 {0} 个包" -f $got7b.Count)
} else {
    Write-Host '[warn] 本机没有非回环 IPv4，跳过 ⑦-5..⑦-7' -ForegroundColor Yellow
}

# ================================================================ 汇总

Write-Host ''
Write-Host '======== 汇总 ========' -ForegroundColor Cyan
Write-Host ("[info] 通过 {0} 项，失败 {1} 项" -f $script:PassCount, $script:FailCount)
if ($script:FailCount -gt 0) {
    Write-Host ("[info] 失败项：{0}" -f ($script:FailNames -join ' / ')) -ForegroundColor Red
}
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
