<#
.SYNOPSIS
    discovery_spoof.ps1 的自动化验收脚本（Windows PowerShell 5.1 自带能力，无外部依赖）。

.DESCRIPTION
    逐项校验发现期冒充器是否按规格工作，全部判据只依赖「退出码 + ASCII 标记 + CSV」，
    不依赖中文输出（避免控制台代码页把结论弄花）：

      T1  静态：文件存在、UTF-8 with BOM、PowerShell 能解析、源码里没有注册表/计划任务/服务写入
      T2  -SelfTest 退出 0，且 ANNO-HEX / SRNT-HEX / OONC-HEX 与抓包原文（本脚本内独立副本）逐字节一致
      T3  负例：把自检 IP 改一个字节后 -SelfTest 必须退出 1 并报出首个差异字节 0x17
      T4  -DryRun 退出 0、打印 ANNO(72B)/OONC(44B)/CANC(112B 抓包原文) 全量 hex，
          且不建 socket、不发包、不建日志文件与目录（自报计数 + 文件系统前后对比）
      T5  实跑 1 秒（不带 -AdvertiseIp，验证自动选路）：退出 0、CSV 有表头与 TX 行
      T6  实跑 3 秒（-DentReply）并注入一条 DENT：必须回 SRNT（同 GUID、回显计数、+0x20=1）
         4705 被 StudentMain 占用时本项记 SKIP（脚本按设计降级为只公告）
      T7  -Probe（只读）：不建 socket、不发包、不建文件；bind/join 实测只在
         显式 -ProbeSend 时才做（正例全 OK，负例「端口被独占占用」必须判 FAIL）
      T8  -NoListen：不 bind、不 join，CSV 只有 TX 且 Note 带 listen=nolisten
      T9  -AlsoOonc：额外发出 44 字节 OONC 到 224.50.50.42:4705，Note 带 off1C=本机冒充 IP
      T10 端口被独占占用且未给 -ReuseAddr：必须 BIND-FAILED + 降级 + exit 0 + Note 带 listen=degraded
      T11 -ListenPort 0：绑到临时端口（listen=ok），不崩
      T15 结构性证明：socket / 发包 / 建文件的裸创建点全部收敛进包装函数，
          -DryRun 与 -Probe 的代码块内不出现任何创建语句（配合 T4g/T7f 的运行期计数）

.PARAMETER ScriptPath
    被测脚本路径，默认同目录下的 discovery_spoof.ps1。

.PARAMETER SkipLive
    只跑静态与干跑项目（T1–T4），不真的发包。

.PARAMETER KeepArtifacts
    保留临时目录（默认跑完删掉）。

.EXAMPLE
    .\discovery_spoof_selftest.ps1

.EXAMPLE
    .\discovery_spoof_selftest.ps1 -SkipLive
#>
[CmdletBinding()]
param(
    [string]$ScriptPath = '',
    [switch]$SkipLive,
    [switch]$KeepArtifacts
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- 判据常量
# 抓包原文（captures/re-discovery.md §4.1 / §6.3），此处单独存一份做交叉校验，
# 不复用被测脚本里的常量 —— 否则等于自己和自己比。
$REF_ANNO_HEX = '414e4e4f01000000010000000000000000000000c0a8646c685e1900000000000000000001000000f85c1900747a2206ca010d009c5c1900d05e190076f07b6f03000080ec145500'
$REF_SRNT_HEX = '53524e54000001000e000000aa3a8dbe2b906645908ea29526218540971000000100000000000000871b'
$REF_OONC_HEX = '4f4f4e430000010010000000196d6af9295bb946ab958a143ecddc26c0a8646c0100000001000000841b0000'
$CSV_HEADER   = 'Timestamp,Kind,Src,Dst,Len,Tag,Off08,Off0C,Off14,Off20,Note'

$script:Pass = 0
$script:Fail = 0
$script:Skip = 0

function Ok  { param([string]$m) $script:Pass++; Write-Host ('[PASS] ' + $m) -ForegroundColor Green }
function Bad { param([string]$m) $script:Fail++; Write-Host ('[FAIL] ' + $m) -ForegroundColor Red }
function Skip { param([string]$m) $script:Skip++; Write-Host ('[SKIP] ' + $m) -ForegroundColor Yellow }

# ---------------------------------------------------------------- 环境

if ([string]::IsNullOrWhiteSpace($ScriptPath)) {
    $ScriptPath = Join-Path $PSScriptRoot 'discovery_spoof.ps1'
}
if (-not (Test-Path $ScriptPath)) { throw "找不到被测脚本：$ScriptPath" }
$ScriptPath = (Resolve-Path $ScriptPath).Path

$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path $psExe)) { $psExe = 'powershell.exe' }

$work = Join-Path $env:TEMP ('discovery_spoof_selftest_' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
[void][System.IO.Directory]::CreateDirectory($work)

# 起一个「占住 UDP 端口」的帮手进程，用来复现 StudentMain 占用 5512 的现场。
# 不给 -Reuse 时是独占绑定（模拟真实占用者），给了则模拟「占用者也设了 SO_REUSEADDR」。
function Start-PortHolder {
    param([int]$Port, [switch]$Reuse)
    $holderPath = Join-Path $work ('holder_{0}_{1}.ps1' -f $Port, [guid]::NewGuid().ToString('n').Substring(0, 6))
    $lines = @('$s = New-Object System.Net.Sockets.UdpClient')
    if ($Reuse) {
        $lines += '$s.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)'
    }
    $lines += ('$s.Client.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, {0})))' -f $Port)
    $lines += 'Start-Sleep -Seconds 20'
    $lines += '$s.Close()'
    Set-Content -Path $holderPath -Value $lines -Encoding UTF8
    return Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $holderPath) -PassThru -WindowStyle Hidden
}

Write-Host ''
Write-Host '===== discovery_spoof.ps1 自动化验收 =====' -ForegroundColor Cyan
Write-Host ("[info] 被测脚本 = {0}" -f $ScriptPath)
Write-Host ("[info] PowerShell = {0}" -f $psExe)
Write-Host ("[info] 临时目录 = {0}" -f $work)
Write-Host ''

# ================================================================ T1 静态
Write-Host '--- T1 静态检查 ---'

$bytes = [System.IO.File]::ReadAllBytes($ScriptPath)
$hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
if ($hasBom) { Ok 'T1a UTF-8 with BOM（PS 5.1 不会按 ANSI 解析中文注释）' }
else { Bad 'T1a 缺少 UTF-8 BOM' }

$text = [System.IO.File]::ReadAllText($ScriptPath, [System.Text.Encoding]::UTF8)

try {
    [void][ScriptBlock]::Create($text)
    Ok 'T1b PowerShell 语法解析通过'
} catch {
    Bad ('T1b 语法解析失败：' + $_.Exception.Message)
}

$forbidden = @('reg add', 'New-ItemProperty', 'HKLM:', 'HKCU:', 'schtasks', 'New-Service', 'sc.exe create', 'Register-ScheduledTask')
$hits = @()
foreach ($f in $forbidden) { if ($text -match [regex]::Escape($f)) { $hits += $f } }
if ($hits.Count -eq 0) { Ok 'T1c 源码未出现注册表/计划任务/服务写入' }
else { Bad ('T1c 源码出现禁止项：' + ($hits -join ', ')) }

# ================================================================ T2 SelfTest 正例
Write-Host '--- T2 自检（正例） ---'

$t2 = Join-Path $work 't2_selftest.txt'
& $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -SelfTest *> $t2
$code2 = $LASTEXITCODE
$txt2 = Get-Content -Raw $t2

if ($code2 -eq 0) { Ok 'T2a -SelfTest 退出码 0' }
else { Bad ("T2a -SelfTest 退出码 {0}（应为 0）" -f $code2) }

if ($txt2 -match 'SELFTEST=PASS') { Ok 'T2b 输出 SELFTEST=PASS' }
else { Bad 'T2b 输出缺少 SELFTEST=PASS' }

$annoHex = ''
if ($txt2 -match 'ANNO-HEX=([0-9a-fA-F]+)') { $annoHex = $Matches[1].ToLower() }
if ($annoHex -eq $REF_ANNO_HEX) { Ok 'T2c ANNO-HEX 与抓包原文逐字节一致（72B）' }
else { Bad ("T2c ANNO-HEX 不一致：脚本输出 {0} 字节，参考 {1} 字节" -f ($annoHex.Length / 2), ($REF_ANNO_HEX.Length / 2)) }

$srntHex = ''
if ($txt2 -match 'SRNT-HEX=([0-9a-fA-F]+)') { $srntHex = $Matches[1].ToLower() }
if ($srntHex -eq $REF_SRNT_HEX) { Ok 'T2d SRNT-HEX 与抓包原文逐字节一致（42B）' }
else { Bad 'T2d SRNT-HEX 不一致' }

$ooncHex = ''
if ($txt2 -match 'OONC-HEX=([0-9a-fA-F]+)') { $ooncHex = $Matches[1].ToLower() }
if ($ooncHex -eq $REF_OONC_HEX) { Ok 'T2e OONC-HEX 与抓包原文逐字节一致（44B）' }
else { Bad 'T2e OONC-HEX 不一致（缺失或字节不符）' }

# ================================================================ T3 SelfTest 负例
Write-Host '--- T3 自检（负例：改掉自检用的固定 IP） ---'

# 注意：不能篡改参考 hex 常量 —— 模板正是从它解析出来的，两边一起变仍然「一致」。
# 真正能证伪的是输入端：把自检 IP 的最后一个字节 108 → 109，则 +0x17 = 0x6d ≠ 0x6c。
$needle = '$testIp = ''192.168.100.108'''
$mutated = $text.Replace($needle, '$testIp = ''192.168.100.109''')
if ($mutated -eq $text) {
    Bad 'T3a 源码里找不到自检 IP 常量，负例无法进行'
} else {
    $mutPath = Join-Path $work 'mutant.ps1'
    [System.IO.File]::WriteAllText($mutPath, $mutated, (New-Object System.Text.UTF8Encoding($true)))
    $t3 = Join-Path $work 't3_mutant.txt'
    & $psExe -NoProfile -ExecutionPolicy Bypass -File $mutPath -SelfTest *> $t3
    $code3 = $LASTEXITCODE
    $txt3 = Get-Content -Raw $t3

    if ($code3 -eq 1) { Ok 'T3a 自检 IP 被改后退出码 1（对比逻辑真的在比字节）' }
    else { Bad ("T3a 自检 IP 被改后退出码 {0}（应为 1，说明自检是走过场）" -f $code3) }

    if ($txt3 -match 'SELFTEST=FAIL') { Ok 'T3b 输出 SELFTEST=FAIL' }
    else { Bad 'T3b 缺少 SELFTEST=FAIL' }

    if ($txt3 -match '0x17') { Ok 'T3c 报出首个差异字节 0x17（+0x14 IP 的最后一字节）' }
    else { Bad 'T3c 未报出首个差异字节 0x17' }
}

# ================================================================ T4 DryRun
Write-Host '--- T4 干跑 ---'

$dryLog = Join-Path $work 'dry.csv'
$t4 = Join-Path $work 't4_dryrun.txt'
& $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -DryRun -AdvertiseIp 192.168.100.108 -LogPath $dryLog *> $t4
$code4 = $LASTEXITCODE
$txt4 = Get-Content -Raw $t4

if ($code4 -eq 0) { Ok 'T4a -DryRun 退出码 0' } else { Bad ("T4a -DryRun 退出码 {0}" -f $code4) }

$dumpRe   = '^\s{2}[0-9a-f]{4}\s{2}([0-9a-f]{2} )+[0-9a-f]{2}\s*$'
$annoSec  = $txt4
if ($txt4.IndexOf('ANNO-HEX=') -gt 0) { $annoSec = $txt4.Substring(0, $txt4.IndexOf('ANNO-HEX=')) }
$dumpLines = @($annoSec -split "`r?`n" | Where-Object { $_ -match $dumpRe })
if ($dumpLines.Count -eq 5) { Ok ('T4b ANNO 段打印了 5 行 × 16 字节 hex dump（72B）') }
else { Bad ("T4b ANNO 段 hex dump 行数 {0}（应为 5）" -f $dumpLines.Count) }

$dryHex = ''
if ($txt4 -match 'ANNO-HEX=([0-9a-fA-F]+)') { $dryHex = $Matches[1].ToLower() }
if ($dryHex -eq $REF_ANNO_HEX) { Ok 'T4c 干跑打印的 ANNO 与抓包原文一致' }
else { Bad 'T4c 干跑打印的 ANNO 与参考不一致' }

if (-not (Test-Path $dryLog)) { Ok 'T4d 干跑没有创建日志文件（确实没发包）' }
else { Bad 'T4d 干跑创建了日志文件' }

if ($txt4 -match '\[done\]') { Bad 'T4e 干跑输出里出现实跑收尾行 [done]' }
else { Ok 'T4e 干跑输出没有实跑迹象（无 [done]）' }

# -Seconds 硬上限 300：给 400 必须被夹到 300（只匹配 ASCII 片段，避免编码干扰）
$t4b = Join-Path $work 't4_hardcap.txt'
& $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -DryRun -AdvertiseIp 192.168.100.108 -Seconds 400 -LogPath (Join-Path $work 'nope.csv') *> $t4b
$txt4b = Get-Content -Raw $t4b
if ($txt4b -match '=\s*300 s') { Ok 'T4f -Seconds 400 被夹到硬上限 300' }
else { Bad 'T4f -Seconds 硬上限没有生效' }

# ---- T4g 审计 F1 回归：干跑自报的 socket / 发送 / 文件计数必须全 0
$drySock = -1; $drySend = -1; $dryFile = -1
if ($txt4 -match 'DRYRUN-SOCKETS=(\d+)') { $drySock = [int]$Matches[1] }
if ($txt4 -match 'DRYRUN-SENDS=(\d+)')   { $drySend = [int]$Matches[1] }
if ($txt4 -match 'DRYRUN-FILES=(\d+)')   { $dryFile = [int]$Matches[1] }
if ($drySock -eq 0 -and $drySend -eq 0 -and $dryFile -eq 0) {
    Ok 'T4g 干跑自报副作用计数全 0（socket 0 / 发送 0 / 文件 0）'
} else {
    Bad ("T4g 干跑副作用计数非 0：socket={0} 发送={1} 文件={2}（-1 = 未打印）" -f $drySock, $drySend, $dryFile)
}

# ---- T4h 审计 F1 的最短复现：不给 -AdvertiseIp 时也必须 0 socket（原来这里会 UDP connect 选路）
$t4h = Join-Path $work 't4_no_adv.txt'
& $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -DryRun *> $t4h
$code4h = $LASTEXITCODE
$txt4h = Get-Content -Raw $t4h
$drySock2 = -1
if ($txt4h -match 'DRYRUN-SOCKETS=(\d+)') { $drySock2 = [int]$Matches[1] }
$predIp = ''
if ($txt4h -match 'AdvertiseIp\s*=\s*(\d+\.\d+\.\d+\.\d+)') { $predIp = $Matches[1] }
if ($code4h -eq 0 -and $drySock2 -eq 0 -and $predIp -ne '') {
    Ok ("T4h 不给 -AdvertiseIp 的干跑：0 socket，仍算出 AdvertiseIp={0}" -f $predIp)
} else {
    Bad ("T4h 默认参数干跑异常：exit={0} socket={1} adv='{2}'" -f $code4h, $drySock2, $predIp)
}

# ---- T4i 干跑必须无条件给出 OONC 全量 hex（44B，与抓包原文一致）
$dryOonc = ''
if ($txt4 -match 'OONC-HEX=([0-9a-fA-F]+)') { $dryOonc = $Matches[1].ToLower() }
if ($dryOonc -eq $REF_OONC_HEX) { Ok 'T4i 干跑无条件打印 OONC 全量 hex，44B 与抓包原文一致' }
else { Bad ("T4i 干跑 OONC hex 不符（{0} 字节，缺失或字节不一致）" -f ($dryOonc.Length / 2)) }

# ---- T4j 干跑给出 CANC 全量参考 hex（112B、tag=CANC；工具不构造也不发送）
$dryCanc = ''
if ($txt4 -match 'CANC-REF-HEX=([0-9a-fA-F]+)') { $dryCanc = $Matches[1].ToLower() }
$cancLen = [int]($dryCanc.Length / 2)
$cancTag = ''
if ($cancLen -ge 4) {
    $cb = New-Object byte[] 4
    for ($k = 0; $k -lt 4; $k++) { $cb[$k] = [Convert]::ToByte($dryCanc.Substring($k * 2, 2), 16) }
    $cancTag = [System.Text.Encoding]::ASCII.GetString($cb)
}
if ($cancLen -eq 112 -and $cancTag -eq 'CANC') {
    Ok 'T4j 干跑给出 CANC 参考全量 hex（112B，tag=CANC，仅对拍不发送）'
} else {
    Bad ("T4j CANC 参考 hex 不符：{0} 字节 tag='{1}'（应为 112B / CANC）" -f $cancLen, $cancTag)
}

# ---- T4k 干跑不建日志目录（文件系统前后对比，不信脚本自报）
$freshCwd = Join-Path $work 'dry_cwd'
[void][System.IO.Directory]::CreateDirectory($freshCwd)
$beforeK = @(Get-ChildItem -LiteralPath $freshCwd -Recurse -Force -ErrorAction SilentlyContinue).Count
$t4k = Join-Path $work 't4_cwd.txt'
$p4k = Start-Process -FilePath $psExe -WorkingDirectory $freshCwd -PassThru -WindowStyle Hidden `
    -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath, '-DryRun') `
    -RedirectStandardOutput $t4k
$null = $p4k.WaitForExit(30000)
$afterK = @(Get-ChildItem -LiteralPath $freshCwd -Recurse -Force -ErrorAction SilentlyContinue)
$logDirK = Test-Path (Join-Path $freshCwd 'discovery_spoof_logs')
if ((-not $logDirK) -and $afterK.Count -eq $beforeK -and (Test-Path $t4k)) {
    Ok ('T4k 干跑在空目录里跑完仍是空目录（未建 discovery_spoof_logs，条目数 {0}）' -f $afterK.Count)
} else {
    Bad ("T4k 干跑有文件系统副作用：logDir={0} 条目 {1}（跑前 {2}）" -f $logDirK, $afterK.Count, $beforeK)
}

# ================================================================ T7 本地能力探测
Write-Host '--- T7 -Probe（正例 + 负例） ---'

$t7 = Join-Path $work 't7_probe.txt'
& $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -Probe *> $t7
$code7 = $LASTEXITCODE
$txt7 = Get-Content -Raw $t7

if ($code7 -eq 0) { Ok 'T7a -Probe 退出码 0' } else { Bad ("T7a -Probe 退出码 {0}" -f $code7) }

$markers = @('PROBE-BIND-PORT-NOREUSE=', 'PROBE-BIND-PORT-REUSE=', 'PROBE-BIND-4705=', 'PROBE-JOIN=', 'PROBE-DONE')
$missing = @($markers | Where-Object { $txt7 -notmatch [regex]::Escape($_) })
if ($missing.Count -eq 0) { Ok 'T7b 四项结论标记与 PROBE-DONE 齐全' }
else { Bad ('T7b 缺少标记：' + ($missing -join ', ')) }

if ($txt7 -match 'AdvertiseIp') { Ok 'T7c 输出含默认 AdvertiseIp 结论' } else { Bad 'T7c 输出缺少 AdvertiseIp' }
if ($txt7 -match '本机 IPv4') { Ok 'T7d 输出含本机 IPv4 列表' } else { Bad 'T7d 输出缺少 IPv4 列表' }

# ---- T7f 审计 F2 回归：只读 -Probe 的 socket / 文件 / 发送计数必须全 0
$p7sock = -1; $p7file = -1; $p7send = -1
if ($txt7 -match 'PROBE-SOCKETS=(\d+)') { $p7sock = [int]$Matches[1] }
if ($txt7 -match 'PROBE-FILES=(\d+)')   { $p7file = [int]$Matches[1] }
if ($txt7 -match 'PROBE-SENDS=(\d+)')   { $p7send = [int]$Matches[1] }
if ($p7sock -eq 0 -and $p7file -eq 0 -and $p7send -eq 0) {
    Ok 'T7f -Probe 只读：socket 0 / 文件 0 / 发包 0（原实现会建 4 个 socket 并 join 组播）'
} else {
    Bad ("T7f -Probe 副作用计数非 0：socket={0} 文件={1} 发送={2}" -f $p7sock, $p7file, $p7send)
}

# ---- T7g 只读模式必须把 bind/join 标成 SKIP（不许假装测过）
if ($txt7 -match 'PROBE-MODE=READONLY' -and $txt7 -match 'PROBE-BIND-PORT-NOREUSE=SKIP' -and
    $txt7 -match 'PROBE-JOIN=SKIP') {
    Ok 'T7g 只读模式把 bind/join 如实标 SKIP'
} else {
    Bad 'T7g 只读模式没有把 bind/join 标成 SKIP（可能假装测过）'
}

# 负例：用帮手进程独占 5601，再让 -ProbeSend 去 bind 5601 —— 必须如实报 FAIL
$holdProbe = $null
try {
    $holdProbe = Start-PortHolder -Port 5601
    Start-Sleep -Milliseconds 1500
    $t7b = Join-Path $work 't7_probe_busy.txt'
    & $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -Probe -ProbeSend -Port 5601 *> $t7b
    $code7b = $LASTEXITCODE
    $txt7b = Get-Content -Raw $t7b
    if ($code7b -eq 0 -and $txt7b -match 'PROBE-BIND-PORT-NOREUSE=FAIL') {
        Ok 'T7h 负例：端口被独占占用时 -ProbeSend 如实报 FAIL'
    } else {
        Bad 'T7h 负例：-ProbeSend 没识别出端口占用'
    }

    # ---- T7i 正向对照：同一个计数器在 -ProbeSend 下必须涨起来（证明 0 不是死数）
    $p7sockB = -1
    if ($txt7b -match 'PROBE-SOCKETS=(\d+)') { $p7sockB = [int]$Matches[1] }
    if ($txt7b -match 'PROBE-MODE=SENDCHECK' -and $p7sockB -ge 1) {
        Ok ('T7i 正向对照：-ProbeSend 下 PROBE-SOCKETS 涨到 {0}（计数器不是死的）' -f $p7sockB)
    } else {
        Bad ("T7i 正向对照失败：PROBE-SOCKETS={0}（应 >=1，说明计数器没接上）" -f $p7sockB)
    }
} finally {
    if ($null -ne $holdProbe) { try { $holdProbe.Kill(); $holdProbe.WaitForExit() } catch { } }
}

# ================================================================ T5 实跑（秒级）
if ($SkipLive) {
    Skip 'T5 实跑（-SkipLive）'
    Skip 'T6 DENT→SRNT（-SkipLive）'
    Skip 'T8 -NoListen（-SkipLive）'
    Skip 'T9 -AlsoOonc（-SkipLive）'
    Skip 'T10 端口被占降级（-SkipLive）'
    Skip 'T11 -ListenPort 0（-SkipLive）'
    Skip 'T12 单播注入（-SkipLive）'
    Skip 'T13 多目标单播（-SkipLive）'
    Skip 'T14 无目标负例（-SkipLive）'
} else {
    Write-Host '--- T5 实跑 1 秒（自动选路） ---'

    $liveCsv = Join-Path $work 'live1s.csv'
    $t5 = Join-Path $work 't5_live1s.txt'
    & $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -Seconds 1 -LogPath $liveCsv *> $t5
    $code5 = $LASTEXITCODE
    $txt5 = Get-Content -Raw $t5

    if ($code5 -eq 0) { Ok 'T5a -Seconds 1 到点退出，退出码 0' }
    else { Bad ("T5a 退出码 {0}（应为 0）" -f $code5) }

    if (Test-Path $liveCsv) {
        $rows5 = @(Get-Content $liveCsv -Encoding UTF8)
        if ($rows5.Count -ge 2 -and $rows5[0] -eq $CSV_HEADER) { Ok ('T5b CSV 表头正确，共 {0} 行' -f $rows5.Count) }
        else { Bad 'T5b CSV 表头不符或没有数据行' }

        $txRows = @($rows5 | Where-Object { $_ -match ',TX,' -and $_ -match ',ANNO,' })
        if ($txRows.Count -ge 1) { Ok ("T5c 记录了 {0} 条 TX ANNO 行" -f $txRows.Count) }
        else { Bad 'T5c CSV 里没有 TX ANNO 行' }

        $rxRows = @($rows5 | Where-Object { $_ -match ',RX,' })
        if ($rxRows.Count -ge 1) { Ok ("T5d 回环收到 {0} 帧（组播收发链路通）" -f $rxRows.Count) }
        else { Skip 'T5d 没收到回环帧（网卡可能关了组播回环，不影响外发）' }

        # ---- T5e 干跑预测的出口 IP 必须与实跑 CSV 里的 Src 一致（多默认路由时干跑不能撒谎）
        $srcIp5 = ''
        if ($txRows.Count -ge 1) { $srcIp5 = (($txRows[0] -split ',')[2] -split ':')[0] }
        if ($predIp -ne '' -and $srcIp5 -ne '') {
            if ($srcIp5 -eq $predIp) { Ok ("T5e 干跑预测的出口 {0} 与实跑 Src 一致" -f $predIp) }
            else { Bad ("T5e 干跑预测 {0} ≠ 实跑 Src {1}（干跑会在选路上骗人）" -f $predIp, $srcIp5) }
        } else {
            Skip 'T5e 缺干跑预测值或实跑 Src，无法交叉验证选路'
        }
    } else { Bad 'T5b 没有生成 CSV' }

    # ============================================================ T6 DENT → SRNT
    Write-Host '--- T6 DENT → SRNT（注入一条 DENT） ---'

    $dentCsv = Join-Path $work 'dent.csv'
    $dentOut = Join-Path $work 't6_out.txt'
    $dentErr = Join-Path $work 't6_err.txt'
    $args6 = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath,
               '-Seconds', '3', '-DentReply', '-AdvertiseIp', '192.168.100.222',
               '-LogPath', $dentCsv)

    $proc6 = Start-Process -FilePath $psExe -ArgumentList $args6 -NoNewWindow -PassThru `
        -RedirectStandardOutput $dentOut -RedirectStandardError $dentErr

    Start-Sleep -Milliseconds 1500

    # DENT 40 字节：GUID=aa3a8dbe…、IP=127.0.0.1、计数 0x1097
    $dent = [byte[]]@(
        0x44, 0x45, 0x4e, 0x54,                                 # 'DENT'
        0x00, 0x00, 0x01, 0x00,                                 # 版本
        0x0c, 0x00, 0x00, 0x00,                                 # 长度 = 40 - 0x1C
        0xaa, 0x3a, 0x8d, 0xbe, 0x2b, 0x90, 0x66, 0x45,
        0x90, 0x8e, 0xa2, 0x95, 0x26, 0x21, 0x85, 0x40,         # GUID（16B）
        0x7f, 0x00, 0x00, 0x01,                                 # +0x1C 学生 IP
        0x7f, 0x00, 0x00, 0x01,                                 # +0x20 学生 IP
        0x97, 0x10, 0x00, 0x00                                  # +0x24 计数 0x1097
    )
    $injected = $false
    try {
        $cli = New-Object System.Net.Sockets.UdpClient
        [void]$cli.Send($dent, $dent.Length, (New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse('127.0.0.1'), 4705)))
        $cli.Close()
        $injected = $true
    } catch {
        Bad ('T6a 注入 DENT 失败：' + $_.Exception.Message)
    }

    $exited = $proc6.WaitForExit(20000)
    if (-not $exited) {
        Bad 'T6b 进程 20 秒内没有退出'
        try { $proc6.Kill() } catch { }
    } elseif ($injected) {
        Ok 'T6b 进程按 -Seconds 3 退出'

        $out6 = ''
        if (Test-Path $dentOut) { $out6 = Get-Content -Raw $dentOut }
        $bound = ($out6 -match 'DENT-REPLY=BOUND')

        if (-not (Test-Path $dentCsv)) {
            Bad 'T6c 没有生成 DENT 场景的 CSV'
        } else {
            $rows6 = @(Get-Content $dentCsv -Encoding UTF8)
            $dentRows = @($rows6 | Where-Object { $_ -match ',DENT,' })
            $srntRows = @($rows6 | Where-Object { $_ -match ',SRNT,' })

            if ($dentRows.Count -eq 1) {
                Ok 'T6c 收到并记录了 1 条 DENT'
                if ($dentRows[0] -match 'cnt=0x97100000' -and $dentRows[0] -match 'aa3a8dbe') {
                    Ok 'T6d DENT 行带正确的 GUID 与计数'
                } else {
                    Bad 'T6d DENT 行的 GUID/计数不对'
                }
                if ($dentRows[0] -match ',ok$' -or $dentRows[0] -match ' ok$') { Ok 'T6e SRNT 回包发送成功' }
                else { Bad 'T6e SRNT 回包发送失败（CSV Note 没有 ok）' }
            } elseif (-not $bound -and $dentRows.Count -eq 0) {
                Skip 'T6c 4705 绑定失败（StudentMain 占用），按设计降级为只公告'
            } else {
                Bad ('T6c DENT 行数 {0}（应为 1）' -f $dentRows.Count)
            }

            if ($srntRows.Count -ge 1) {
                $s = $srntRows[0]
                if ($s -match ',SRNT,' -and $s -match ',0e000000,' -and $s -match ',aa3a8dbe,' -and $s -match ',01000000,' -and $s -match 'cnt=0x97100000') {
                    Ok 'T6f 回环收到 SRNT 42B：Off08=0e000000、同 GUID、Off20=01000000、计数回显'
                } else {
                    Bad ('T6f SRNT 内容不符：' + $s)
                }
            } else {
                Skip 'T6f 没看到 SRNT 回环帧（对端不在本机或回环被过滤）'
            }
        }
    }

    # ============================================================ T8 -NoListen
    Write-Host '--- T8 -NoListen（只发） ---'

    $nlCsv = Join-Path $work 'nolisten.csv'
    $t8 = Join-Path $work 't8_nolisten.txt'
    & $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -NoListen -Seconds 2 -LogPath $nlCsv *> $t8
    $code8 = $LASTEXITCODE
    $txt8 = Get-Content -Raw $t8

    if ($code8 -eq 0) { Ok 'T8a -NoListen 退出码 0' } else { Bad ("T8a 退出码 {0}" -f $code8) }
    if (Test-Path $nlCsv) {
        $rows8 = @(Get-Content $nlCsv -Encoding UTF8)
        $tx8 = @($rows8 | Where-Object { $_ -match ',TX,' })
        $rx8 = @($rows8 | Where-Object { $_ -match ',(RX|RX4705),' })
        if ($rows8[0] -eq $CSV_HEADER) { Ok 'T8b CSV 表头正确' } else { Bad 'T8b CSV 表头不符' }
        if ($tx8.Count -ge 1) { Ok ('T8c 只发模式仍写出 {0} 条 TX 行' -f $tx8.Count) } else { Bad 'T8c 没有 TX 行' }
        $withFlag = @($tx8 | Where-Object { $_ -match 'listen=nolisten' })
        if ($tx8.Count -gt 0 -and $withFlag.Count -eq $tx8.Count) { Ok 'T8d 全部 TX 行 Note 带 listen=nolisten' }
        else { Bad 'T8d TX 行缺少 listen=nolisten' }
        if ($rx8.Count -eq 0) { Ok 'T8e 没有 RX 行（确实没 bind、没 join）' } else { Bad ('T8e 出现了 {0} 条 RX 行' -f $rx8.Count) }
    } else { Bad 'T8b 没有生成 CSV' }
    if ($txt8 -match 'LISTEN=ok') { Bad 'T8f 只发模式居然绑定成功了' } else { Ok 'T8f 输出没有 LISTEN=ok' }

    # ============================================================ T9 -AlsoOonc
    Write-Host '--- T9 -AlsoOonc（双通道） ---'

    $ooncCsv = Join-Path $work 'oonc.csv'
    $t9 = Join-Path $work 't9_oonc.txt'
    & $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -AlsoOonc -Seconds 2 -LogPath $ooncCsv *> $t9
    $code9 = $LASTEXITCODE
    if ($code9 -eq 0) { Ok 'T9a -AlsoOonc 退出码 0' } else { Bad ("T9a 退出码 {0}" -f $code9) }

    if (Test-Path $ooncCsv) {
        $rows9 = @(Get-Content $ooncCsv -Encoding UTF8)
        $o9 = @($rows9 | Where-Object { $_ -match ',OONC,' })
        if ($o9.Count -ge 1) { Ok ('T9b 记录了 {0} 条 OONC 发送' -f $o9.Count) } else { Bad 'T9b 没有 OONC 行' }
        if ($o9.Count -ge 1) {
            $f9 = $o9[0]
            if ($f9 -match ',44,OONC,' -and $f9 -match '224\.50\.50\.42:4705' -and $f9 -match 'off1C=[0-9a-f]{8}') {
                Ok 'T9c OONC 行：44 字节、目的 224.50.50.42:4705、Note 带 off1C'
            } else {
                Bad ('T9c OONC 行字段不符：' + $f9)
            }
            $ipInNote = ''
            if ($f9 -match 'adv=(\d+\.\d+\.\d+\.\d+)') { $ipInNote = $Matches[1] }
            $ipHex = ''
            if ($f9 -match 'off1C=([0-9a-f]{8})') { $ipHex = $Matches[1] }
            if ($ipInNote -ne '' -and $ipHex -ne '') {
                $parts = $ipInNote.Split('.')
                $expect = ('{0:x2}{1:x2}{2:x2}{3:x2}' -f [int]$parts[0], [int]$parts[1], [int]$parts[2], [int]$parts[3])
                if ($ipHex -eq $expect) { Ok 'T9d OONC 的 +0x1C 确实是 AdvertiseIp' }
                else { Bad ("T9d off1C={0} 与 adv 推出的 {1} 不符" -f $ipHex, $expect) }
            }
        }
    } else { Bad 'T9b 没有生成 CSV' }

    # ============================================================ T10 端口被占 → 降级
    Write-Host '--- T10 端口被独占占用 → BIND-FAILED 降级 ---'

    $degPort = 5602
    $holdDeg = $null
    try {
        $holdDeg = Start-PortHolder -Port $degPort
        Start-Sleep -Milliseconds 1500
        $degCsv = Join-Path $work 'degraded.csv'
        $t10 = Join-Path $work 't10_degraded.txt'
        & $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -ListenPort $degPort -Seconds 2 -LogPath $degCsv *> $t10
        $code10 = $LASTEXITCODE
        $txt10 = Get-Content -Raw $t10

        if ($code10 -eq 0) { Ok 'T10a 端口被占仍然退出码 0（不崩）' } else { Bad ("T10a 退出码 {0}" -f $code10) }
        if ($txt10 -match 'BIND-FAILED') { Ok 'T10b 打印 BIND-FAILED' } else { Bad 'T10b 没有打印 BIND-FAILED' }
        if (Test-Path $degCsv) {
            $rows10 = @(Get-Content $degCsv -Encoding UTF8)
            $txAll = @($rows10 | Where-Object { $_ -match ',TX,' })
            $txDeg = @($txAll | Where-Object { $_ -match 'listen=degraded' })
            if ($txAll.Count -ge 1 -and $txDeg.Count -eq $txAll.Count) { Ok ('T10c {0} 条 TX 行全部记为 listen=degraded' -f $txAll.Count) }
            else { Bad 'T10c TX 行没有记 listen=degraded' }
        } else { Bad 'T10c 降级后没有生成 CSV' }
    } finally {
        if ($null -ne $holdDeg) { try { $holdDeg.Kill(); $holdDeg.WaitForExit() } catch { } }
    }

    # ============================================================ T11 -ListenPort 0
    Write-Host '--- T11 -ListenPort 0（临时端口） ---'

    $lp0Csv = Join-Path $work 'listenport0.csv'
    $t11 = Join-Path $work 't11_lp0.txt'
    & $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -ListenPort 0 -Seconds 1 -LogPath $lp0Csv *> $t11
    $code11 = $LASTEXITCODE
    $txt11 = Get-Content -Raw $t11
    if ($code11 -eq 0 -and $txt11 -match 'LISTEN=ok') { Ok 'T11a -ListenPort 0 绑到临时端口并正常退出' }
    else { Bad ("T11a -ListenPort 0 表现异常（exit={0}）" -f $code11) }
    if (Test-Path $lp0Csv) { Ok 'T11b 有 CSV' } else { Bad 'T11b 没有 CSV' }

    # ============================================================ T12 单播注入
    Write-Host '--- T12 单播注入（-NoListen -NoMulticast -UnicastTarget 127.0.0.1） ---'

    $uniPort = 5512
    $ln = $null
    try {
        $ln = New-Object System.Net.Sockets.UdpClient
        $ln.Client.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse('127.0.0.1'), $uniPort)))
    } catch {
        try { $ln.Close() } catch { }
        $ln = $null
        $uniPort = 5612
        try {
            $ln = New-Object System.Net.Sockets.UdpClient
            $ln.Client.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse('127.0.0.1'), $uniPort)))
        } catch { try { $ln.Close() } catch { }; $ln = $null }
    }

    if ($null -eq $ln) {
        Skip 'T12 本机 5512/5612 都被占用，起不了监听器'
    } else {
        $ln.Client.ReceiveTimeout = 5000
        $uniCsv = Join-Path $work 'unicast.csv'
        $t12 = Join-Path $work 't12_unicast.txt'
        $procU = Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath,
            '-NoListen', '-NoMulticast', '-UnicastTarget', '127.0.0.1', '-UnicastPort', "$uniPort",
            '-Seconds', '2', '-AdvertiseIp', '192.168.100.222', '-LogPath', $uniCsv) -PassThru -WindowStyle Hidden `
            -RedirectStandardOutput $t12

        $got = 0
        $firstU = $null
        for ($i = 0; $i -lt 4; $i++) {
            $rep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
            try { $du = $ln.Receive([ref]$rep) } catch { break }
            $got++
            if ($null -eq $firstU) { $firstU = $du }
        }
        try { $ln.Close() } catch { }
        $null = $procU.WaitForExit(15000)

        if ($got -ge 1) { Ok ("T12a 本机 127.0.0.1:{0} 收到 {1} 帧单播" -f $uniPort, $got) }
        else { Bad ("T12a 本机 127.0.0.1:{0} 没收到单播" -f $uniPort) }

        if ($null -ne $firstU) {
            $tagU = [System.Text.Encoding]::ASCII.GetString($firstU, 0, 4)
            $offU = (($firstU[20..23] | ForEach-Object { $_.ToString('x2') }) -join '')
            if ($firstU.Length -eq 72 -and $tagU -eq 'ANNO' -and $offU -eq 'c0a864de') {
                Ok 'T12b 单播报文：72B、tag=ANNO、+0x14=192.168.100.222（任意 IP 不被纠正）'
            } else {
                Bad ("T12b 单播报文不符：len={0} tag={1} off14={2}" -f $firstU.Length, $tagU, $offU)
            }
        }

        if (Test-Path $uniCsv) {
            $rowsU = @(Get-Content $uniCsv -Encoding UTF8)
            $txU = @($rowsU | Where-Object { $_ -match ',TX,' -and $_ -match 'unicast' })
            if ($txU.Count -ge 1 -and $txU[0] -match (',127\.0\.0\.1:{0},' -f $uniPort)) {
                Ok ('T12c CSV 记录 {0} 条单播 TX，目的地址/端口正确' -f $txU.Count)
            } else {
                Bad 'T12c CSV 里的单播目的地址/端口不对'
            }
            $multiRows = @($rowsU | Where-Object { $_ -match '225\.2\.2\.1:5512' })
            if ($multiRows.Count -eq 0) { Ok 'T12d -NoMulticast 生效：没有组播 TX 行' }
            else { Bad ('T12d 仍出现 {0} 条组播 TX 行' -f $multiRows.Count) }
        } else { Bad 'T12c 没有生成 CSV' }
    }

    # ============================================================ T13 多目标（逗号分隔）
    Write-Host '--- T13 多目标单播（逗号分隔） ---'

    $multiCsv = Join-Path $work 'unicast_multi.csv'
    $t13 = Join-Path $work 't13_multi.txt'
    & $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -NoListen -NoMulticast -UnicastTarget '127.0.0.1,127.0.0.2' -UnicastPort 5613 -Seconds 1 -LogPath $multiCsv *> $t13
    $code13 = $LASTEXITCODE
    if ($code13 -eq 0) { Ok 'T13a 多目标模式退出码 0' } else { Bad ("T13a 退出码 {0}" -f $code13) }
    if (Test-Path $multiCsv) {
        $rowsM = @(Get-Content $multiCsv -Encoding UTF8 | Where-Object { $_ -match 'unicast' })
        $dstM = @($rowsM | ForEach-Object { ($_ -split ',')[3] } | Select-Object -Unique)
        if ($dstM.Count -eq 2) { Ok ('T13b 两个目标都发出：{0}' -f ($dstM -join ' / ')) }
        else { Bad ('T13b 目标数 {0}（应为 2）：{1}' -f $dstM.Count, ($dstM -join ' / ')) }
    } else { Bad 'T13b 没有生成 CSV' }

    # ============================================================ T14 负例：无目标且关组播
    Write-Host '--- T14 负例：-NoMulticast 且没有单播目标 ---'

    $t14 = Join-Path $work 't14_nosend.txt'
    & $psExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -NoMulticast -Seconds 1 -LogPath (Join-Path $work 'nosend.csv') *> $t14
    $code14 = $LASTEXITCODE
    if ($code14 -eq 4) { Ok 'T14 一条都没发出去时 exit 4（不谎报成功）' }
    else { Bad ("T14 退出码 {0}（应为 4）" -f $code14) }
}

# ================================================================ T15 零副作用的结构性证明
# 运行期计数器能证明「这次没建 socket」，但证明不了「计数器覆盖了所有创建点」。
# 下面用源码静态扫描补上这一环：裸创建点必须只剩包装函数里那一处，
# 且 -DryRun / -Probe 两个分支块内不许出现任何创建/发包语句。
Write-Host '--- T15 零副作用的结构性证明（静态扫描） ---'

function Count-Lit { param([string]$Hay, [string]$Needle) return @([regex]::Matches($Hay, [regex]::Escape($Needle))).Count }

$nSocketNew = Count-Lit $text '[System.Net.Sockets.Socket]::new('
$nUdpNew    = Count-Lit $text '[System.Net.Sockets.UdpClient]::new('
if ($nSocketNew -eq 1 -and $nUdpNew -eq 1) {
    Ok ("T15a socket 裸创建点各只剩 1 处（Socket={0} / UdpClient={1}，均在包装函数内）" -f $nSocketNew, $nUdpNew)
} else {
    Bad ("T15a socket 裸创建点不是 1 处：Socket={0} UdpClient={1}（存在绕过 StatSock 的路径）" -f $nSocketNew, $nUdpNew)
}

$nDirNew = Count-Lit $text '[System.IO.Directory]::CreateDirectory('
$nSwNew  = Count-Lit $text '[System.IO.StreamWriter]::new('
if ($nDirNew -eq 1 -and $nSwNew -eq 1) {
    Ok ("T15b 文件裸创建点各只剩 1 处（CreateDirectory={0} / StreamWriter={1}）" -f $nDirNew, $nSwNew)
} else {
    Bad ("T15b 文件裸创建点不是 1 处：CreateDirectory={0} StreamWriter={1}" -f $nDirNew, $nSwNew)
}

$nSend = Count-Lit $text '.Send('
if ($nSend -eq 1) { Ok 'T15c 发包点只剩 1 处（在 Send-SpoofDatagram 内）' }
else { Bad ("T15c 发包点不是 1 处：{0}（存在绕过 StatSend 的发包路径）" -f $nSend) }

function Get-BlockText {
    param([string[]]$Lines, [string]$Pattern)
    $start = -1
    for ($i = 0; $i -lt $Lines.Count; $i++) { if ($Lines[$i] -match $Pattern) { $start = $i; break } }
    if ($start -lt 0) { return $null }
    $end = $Lines.Count - 1
    for ($j = $start + 1; $j -lt $Lines.Count; $j++) { if ($Lines[$j] -match '^}') { $end = $j; break } }
    return (($Lines[$start..$end]) -join "`n")
}

$forbiddenInBlock = @(
    '[System.Net.Sockets.Socket]::new(',
    '[System.Net.Sockets.UdpClient]::new(',
    '[System.IO.Directory]::CreateDirectory(',
    '[System.IO.StreamWriter]::new(',
    '.Send(',
    '.Bind(',
    'JoinMulticastGroup',
    'Test-UdpBind',
    'Test-MulticastJoin',
    'Get-PrimaryIpv4 -ProbeHost'
)

$srcLines = [System.IO.File]::ReadAllLines($ScriptPath, [System.Text.Encoding]::UTF8)
$blockSpecs = @(
    @{ Id = 'T15d'; Name = 'DryRun'; Pattern = '^if \(\$DryRun\) \{' },
    @{ Id = 'T15e'; Name = 'Probe';  Pattern = '^if \(\$Probe\) \{' }
)
foreach ($spec in $blockSpecs) {
    $blk = Get-BlockText -Lines $srcLines -Pattern $spec.Pattern
    if ($null -eq $blk) {
        Bad ("{0} 定位 -{1} 分支块失败（源码结构变了，本断言失效）" -f $spec.Id, $spec.Name)
        continue
    }
    $hit = @($forbiddenInBlock | Where-Object { $blk.Contains($_) })
    if ($hit.Count -eq 0) {
        Ok ("{0} -{1} 分支块内没有任何 socket/发包/建文件语句" -f $spec.Id, $spec.Name)
    } else {
        Bad ("{0} -{1} 分支块内出现创建语句：{2}" -f $spec.Id, $spec.Name, ($hit -join ', '))
    }
}

# -ProbeSend 的主动检查只能有一个调用点，且必须被 $ProbeSend 守卫
$psCalls   = @($srcLines | Where-Object { $_ -match 'Invoke-ProbeSendChecks' })
$psGuarded = @($psCalls | Where-Object { $_ -match '\$ProbeSend' })
if ($psCalls.Count -eq 2 -and $psGuarded.Count -eq 1) {
    Ok 'T15f 主动检查只有 1 个调用点且被 $ProbeSend 守卫（另一处是函数定义）'
} else {
    Bad ("T15f Invoke-ProbeSendChecks 出现 {0} 处、带 $ProbeSend 守卫的 {1} 处（应为 2 / 1）" -f $psCalls.Count, $psGuarded.Count)
}

# ================================================================ 汇总

Write-Host ''
Write-Host ('===== 汇总：PASS {0} / FAIL {1} / SKIP {2} =====' -f $script:Pass, $script:Fail, $script:Skip) -ForegroundColor Cyan
Write-Host ("[info] 产物目录 = {0}" -f $work)

if (-not $KeepArtifacts -and $script:Fail -eq 0) {
    try { Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue } catch { }
} elseif (-not $KeepArtifacts) {
    Write-Host '[info] 有失败项，保留产物以便排查' -ForegroundColor Yellow
}

if ($script:Fail -gt 0) { Write-Host 'SELFTEST=FAIL' -ForegroundColor Red; exit 1 }
Write-Host 'SELFTEST=PASS' -ForegroundColor Green
exit 0
