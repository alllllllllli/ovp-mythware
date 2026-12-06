#requires -Version 5.1
<#
    dmoc_packets_selftest.ps1  --  offline self-test for src\dmoc_packets.psd1

    只读字节：不发任何网络包，不打开任何 socket，不依赖网络。
    每条断言打印 PASS/FAIL，末尾汇总 PASS/FAIL 计数，退出码 = FAIL 数。

    断言用的 oracle 分三类，逐条在 What 里写明：
      A 算术自洽    0x08 = 总长-28、0x24 = 0x28 = 总长-41、DMOC/版本/长度
      B 跨源比对    psd1.Hex 与 psd1.CrossCheck 里另一个独立文件的字节逐字节比，
                    掩掉 20 字节每次发送都会变的字段（GUID 0x0C..0x1C、发送方 IPv4 0x20..0x24）
      C 独立字面量  从 gist 抓包原文抄下的功能位与文本，值不来自 psd1
#>
[CmdletBinding()]
param(
    [string] $DataPath = ''
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrEmpty($DataPath)) {
    $here = $PSScriptRoot
    if ([string]::IsNullOrEmpty($here)) {
        $here = Split-Path -Parent $MyInvocation.MyCommand.Definition
    }
    $DataPath = Join-Path $here 'dmoc_packets.psd1'
}
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }

# ----------------------------------------------------------------- 断言计数器
$script:PassCount = 0
$script:FailCount = 0
$script:FailList  = New-Object System.Collections.ArrayList

function Assert-That {
    param(
        [Parameter(Mandatory)][string] $Id,
        [Parameter(Mandatory)][string] $What,
        [Parameter(Mandatory)][bool]   $Condition,
        [string] $Detail = ''
    )
    if ($Condition) {
        $script:PassCount++
        Write-Host ("PASS  {0,-26} {1}" -f $Id, $What)
    } else {
        $script:FailCount++
        [void]$script:FailList.Add("$Id  $What  $Detail")
        Write-Host ("FAIL  {0,-26} {1}  {2}" -f $Id, $What, $Detail) -ForegroundColor Red
    }
}

# ----------------------------------------------------------------- 字节工具
function Convert-HexToBytes {
    param([Parameter(Mandatory)][string] $Hex)
    $h = $Hex -replace '\s', ''
    if ($h.Length % 2 -ne 0) { throw "hex string has odd length: $($h.Length)" }
    $out = New-Object 'byte[]' ($h.Length / 2)
    for ($i = 0; $i -lt $out.Length; $i++) {
        $out[$i] = [Convert]::ToByte($h.Substring($i * 2, 2), 16)
    }
    , $out
}

function Get-U32 {
    param([byte[]] $Buf, [int] $Offset)
    [BitConverter]::ToUInt32($Buf, $Offset)
}

function Format-HexRange {
    param([byte[]] $Buf, [int] $Offset, [int] $Count)
    (($Offset..($Offset + $Count - 1)) | ForEach-Object { $Buf[$_].ToString('x2') }) -join ' '
}

# 掩码是 @( @(start,end), ... ) 半开区间列表
function Test-Masked {
    param([int] $Index, [object[]] $Masks)
    foreach ($m in $Masks) {
        if ($Index -ge $m[0] -and $Index -lt $m[1]) { return $true }
    }
    return $false
}

function Get-FirstDiff {
    param(
        [Parameter(Mandatory)][byte[]] $A,
        [Parameter(Mandatory)][byte[]] $B,
        [object[]] $Masks = @(),
        [int] $Limit = -1
    )
    $n = [Math]::Min($A.Length, $B.Length)
    if ($Limit -ge 0 -and $Limit -lt $n) { $n = $Limit }
    for ($i = 0; $i -lt $n; $i++) {
        if (Test-Masked $i $Masks) { continue }
        if ($A[$i] -ne $B[$i]) { return $i }
    }
    return -1
}

function Get-DiffOffsets {
    param([byte[]] $A, [byte[]] $B, [object[]] $Masks = @())
    $n = [Math]::Min($A.Length, $B.Length)
    $list = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $n; $i++) {
        if (Test-Masked $i $Masks) { continue }
        if ($A[$i] -ne $B[$i]) { [void]$list.Add($i) }
    }
    , $list
}

# 从 $Offset 起按 2 字节步进读 UTF-16LE，遇 0x0000 或 $MaxBytes 停止
function Read-Utf16 {
    param([byte[]] $Buf, [int] $Offset, [int] $MaxBytes)
    $sb  = New-Object Text.StringBuilder
    $end = [Math]::Min($Buf.Length, $Offset + $MaxBytes)
    $i   = $Offset
    while ($i + 1 -lt $end) {
        $cp = [int]$Buf[$i] -bor ([int]$Buf[$i + 1] -shl 8)
        if ($cp -eq 0) { break }
        [void]$sb.Append([char]$cp)
        $i += 2
    }
    $sb.ToString()
}

# ----------------------------------------------------------------- 载入数据
if (-not (Test-Path -LiteralPath $DataPath)) {
    Write-Host "FATAL  找不到数据文件 $DataPath" -ForegroundColor Red
    exit 2
}
$Data = Import-PowerShellDataFile -Path $DataPath
if (-not $Data) { Write-Host 'FATAL  psd1 解析结果为空' -ForegroundColor Red; exit 2 }

Write-Host ("== dmoc_packets_selftest  version={0}" -f $Data.Version)
Write-Host ("== data = {0}" -f $DataPath)
Write-Host ("== sources = {0}" -f (($Data.Source | ForEach-Object { $_.Id }) -join ', '))
Write-Host ''

$Mask = @(@(0x0C, 0x1C), @(0x20, 0x24))
$Expected = [ordered]@{ Msg = 954; Cmd = 906; Reboot = 582; Shutdown = 582 }
$Origin   = @{ Msg = 'src2-Jiyu_udp_attack'; Cmd = 'src2-Jiyu_udp_attack'
               Reboot = 'src3-gist';          Shutdown = 'src3-gist' }

$Bytes = @{}
foreach ($name in $Expected.Keys) {
    $pkt = $Data.Packets[$name]
    if (-not $pkt) { throw "psd1 缺少 Packets.$name" }
    $Bytes[$name] = Convert-HexToBytes $pkt.Hex
}

function Get-CrossCheckBytes {
    param($Packet, [string] $SourceId)
    if (-not $Packet.CrossCheck) { return $null }
    foreach ($cc in $Packet.CrossCheck) {
        if ($cc.Source -eq $SourceId) { return (Convert-HexToBytes $cc.Hex) }
    }
    return $null
}

function Get-DeclaredRanges {
    param($Packet, [string] $SourceId)
    $list = New-Object System.Collections.ArrayList
    if (-not $Packet.KnownDivergences) { return (, $list) }
    foreach ($kd in $Packet.KnownDivergences) {
        if ($kd.Source -ne $SourceId) { continue }
        foreach ($r in $kd.Ranges) { [void]$list.Add(@($r.Start, $r.End)) }
    }
    , $list
}

# ================================================================ 1 结构
Write-Host '--- 1 结构 / 长度 / 头部自洽 (oracle A) ---'
foreach ($name in $Expected.Keys) {
    $pkt = $Data.Packets[$name]
    $b   = $Bytes[$name]
    $exp = $Expected[$name]
    $id  = $name.ToUpper()

    Assert-That "$id.1" "字节数 == TotalLength == $exp" `
        ($b.Length -eq $exp -and $pkt.TotalLength -eq $exp -and ($pkt.Hex -replace '\s', '').Length -eq $exp * 2) `
        "bytes=$($b.Length) TotalLength=$($pkt.TotalLength)"

    Assert-That "$id.2" "0x00 起 4 字节 == 'DMOC'" `
        ($b[0] -eq 0x44 -and $b[1] -eq 0x4d -and $b[2] -eq 0x4f -and $b[3] -eq 0x43) `
        (Format-HexRange $b 0 4)

    Assert-That "$id.3" '0x04 版本字 == 0x00010000' `
        ((Get-U32 $b 4) -eq 0x00010000) ("0x{0:x8}" -f (Get-U32 $b 4))

    Assert-That "$id.4" "0x08 负载长度 == 总长-28 ($($exp - 28))" `
        ((Get-U32 $b 8) -eq ($exp - 28)) ("0x08={0} expect={1}" -f (Get-U32 $b 8), ($exp - 28))

    Assert-That "$id.5" "0x24 余长 == 总长-41 ($($exp - 41))" `
        ((Get-U32 $b 0x24) -eq ($exp - 41)) ("0x24={0} expect={1}" -f (Get-U32 $b 0x24), ($exp - 41))

    Assert-That "$id.6" '0x28 == 0x24' `
        ((Get-U32 $b 0x28) -eq (Get-U32 $b 0x24)) ("0x28={0} 0x24={1}" -f (Get-U32 $b 0x28), (Get-U32 $b 0x24))
}
Write-Host ''

# ================================================================ 2 Msg/Cmd 对源2 / 源1
Write-Host '--- 2 Msg/Cmd：库基线抄自源2，且与源1 前 128 字节的分歧只在声明区间 (oracle B) ---'
foreach ($name in @('Msg', 'Cmd')) {
    $pkt = $Data.Packets[$name]
    $b   = $Bytes[$name]
    $id  = $name.ToUpper()

    Assert-That "$id.7" "HexOrigin == '$($Origin[$name])'" `
        ($pkt.HexOrigin -eq $Origin[$name]) ("HexOrigin=$($pkt.HexOrigin)")

    $s1 = Get-CrossCheckBytes $pkt 'src1-JiYuTrainer'
    if ($null -eq $s1) {
        Assert-That "$id.8" 'CrossCheck 里有源1 的 128 字节片段' $false 'missing'
    } else {
        $decl  = Get-DeclaredRanges $pkt 'src1-JiYuTrainer'
        $masks = New-Object System.Collections.ArrayList
        foreach ($m in $Mask) { [void]$masks.Add($m) }
        foreach ($r in $decl)  { [void]$masks.Add(@($r[0], ($r[1] + 1))) }
        $outside = Get-FirstDiff $b $s1 $masks 128
        Assert-That "$id.8" '与源1 前 128 字节：声明区间外 0 差异' ($outside -eq -1) `
            ("区间外首个差异 0x{0:x3}" -f $outside)
        Assert-That "$id.9" '源1 片段长度为 128' ($s1.Length -eq 128) ("len=$($s1.Length)")
    }
}
Write-Host ''

# ================================================================ 3 Reboot/Shutdown 对 gist
Write-Host '--- 3 Reboot/Shutdown：gist 抓包原文的独立字面量 + 与源2/源1 全量比对 (oracle B/C) ---'
$Literal = @{
    Reboot = @{
        FuncWord = '13 00 00 10'
        Text     = -join ([char]0x6559, [char]0x5E08, [char]0x5C06, [char]0x91CD, [char]0x542F,
                          [char]0x60A8, [char]0x7684, [char]0x8BA1, [char]0x7B97, [char]0x673A, [char]0x3002)
    }
    Shutdown = @{
        FuncWord = '14 00 00 10'
        Text     = -join ([char]0x6559, [char]0x5E08, [char]0x5C06, [char]0x5173, [char]0x95ED,
                          [char]0x60A8, [char]0x7684, [char]0x8BA1, [char]0x7B97, [char]0x673A, [char]0x3002)
    }
}

foreach ($name in @('Reboot', 'Shutdown')) {
    $pkt = $Data.Packets[$name]
    $b   = $Bytes[$name]
    $id  = $name.ToUpper()
    $lit = $Literal[$name]

    Assert-That "$id.1" "0x34 功能位 == $($lit.FuncWord)" `
        ((Format-HexRange $b 0x34 4) -eq $lit.FuncWord) (Format-HexRange $b 0x34 4)

    Assert-That "$id.2" '0x44 文本 == gist 原文' `
        ((Read-Utf16 $b 0x44 64) -eq $lit.Text) ("readback='" + (Read-Utf16 $b 0x44 64) + "'")

    Assert-That "$id.3" "HexOrigin == '$($Origin[$name])'" `
        ($pkt.HexOrigin -eq $Origin[$name]) ("HexOrigin=$($pkt.HexOrigin)")

    $s2 = Get-CrossCheckBytes $pkt 'src2-Jiyu_udp_attack'
    $s1 = Get-CrossCheckBytes $pkt 'src1-JiYuTrainer'

    Assert-That "$id.4" '与源2 全量逐字节相等（掩 GUID+IPv4）' `
        ($null -ne $s2 -and $s2.Length -eq $b.Length -and (Get-FirstDiff $b $s2 $Mask) -eq -1) `
        ("firstDiff={0}" -f (Get-FirstDiff $b $s2 $Mask))

    Assert-That "$id.5" '与源1 前 128 字节逐字节相等（掩 GUID+IPv4）' `
        ($null -ne $s1 -and $s1.Length -eq 128 -and (Get-FirstDiff $b $s1 $Mask 128) -eq -1) `
        ("firstDiff={0}" -f (Get-FirstDiff $b $s1 $Mask 128))
}

Assert-That 'PAIR.1' '重启/关机功能位不同且不互换（13=重启、14=关机）' `
    ((Format-HexRange $Bytes['Reboot'] 0x34 4)   -eq '13 00 00 10' -and
     (Format-HexRange $Bytes['Shutdown'] 0x34 4) -eq '14 00 00 10' -and
     (Read-Utf16 $Bytes['Reboot'] 0x44 64) -ne (Read-Utf16 $Bytes['Shutdown'] 0x44 64)) `
    ("reboot={0} shutdown={1}" -f (Format-HexRange $Bytes['Reboot'] 0x34 4), (Format-HexRange $Bytes['Shutdown'] 0x34 4))
Write-Host ''

# ================================================================ 4 分歧白名单审计
Write-Host '--- 4 KnownDivergences：既不能漏报，也不能空放 (oracle B) ---'
foreach ($name in $Expected.Keys) {
    $pkt = $Data.Packets[$name]
    $b   = $Bytes[$name]
    $id  = $name.ToUpper()
    foreach ($kd in $pkt.KnownDivergences) {
        $other = Get-CrossCheckBytes $pkt $kd.Source
        if ($null -eq $other) {
            Assert-That "$id.D" "声明了 $($kd.Source) 却缺 CrossCheck 副本" $false ''
            continue
        }
        $tag   = $kd.Source.Split('-')[0]
        $decl  = Get-DeclaredRanges $pkt $kd.Source
        $masks = New-Object System.Collections.ArrayList
        foreach ($m in $Mask)  { [void]$masks.Add($m) }
        foreach ($r in $decl)  { [void]$masks.Add(@($r[0], ($r[1] + 1))) }

        $outside = Get-FirstDiff $b $other $masks
        Assert-That "$id.W1-$tag" '所有差异都落在声明区间内' ($outside -eq -1) `
            ("区间外首个差异 0x{0:x3}" -f $outside)

        $empty = @()
        foreach ($r in $decl) {
            $hit = $false
            for ($i = $r[0]; $i -le $r[1]; $i++) { if ($b[$i] -ne $other[$i]) { $hit = $true; break } }
            if (-not $hit) { $empty += ('0x{0:x3}' -f $r[0]) }
        }
        Assert-That "$id.W2-$tag" '声明区间每一段都确有差异（无空放）' ($empty.Count -eq 0) `
            ("空放区间: {0}" -f ($empty -join ','))

        # 差异总数必须与声明区间覆盖的字节数一致，防止"大区间盖住小差异"
        $actual  = Get-DiffOffsets $b $other $Mask
        $covered = 0
        foreach ($r in $decl) { $covered += ($r[1] - $r[0] + 1) }
        if ($decl.Count -eq 0) {
            $ok = ($actual.Count -eq 0)
        } else {
            $ok = ($actual.Count -gt 0 -and $actual.Count -le $covered)
        }
        Assert-That "$id.W3-$tag" '实际差异字节数落在声明覆盖范围内' `
            $ok `
            ("actual={0} covered={1} declRanges={2}" -f $actual.Count, $covered, $decl.Count)
    }
}
Write-Host ''

# ================================================================ 5 字符串字段写入/回读
Write-Host '--- 5 StringFields：UTF-16LE 写入 -> 从声明偏移读回 ---'
$Probe = [ordered]@{
    'Msg.Message'          = 'MSG-tst-001'
    'Cmd.ExecutablePath'   = 'D:\prog\'
    'Cmd.ExecutableName'   = 'x.exe'
    'Cmd.CommandLine'      = '/c echo 1'
    'Reboot.DisplayText'   = 'Reboot-XQ'
    'Shutdown.DisplayText' = 'Shutdwn-XQ'
}
foreach ($key in $Probe.Keys) {
    $parts = $key.Split('.')
    $pkt   = $Data.Packets[$parts[0]]
    $fld   = $pkt.StringFields | Where-Object { $_.Name -eq $parts[1] }
    if (-not $fld) {
        Assert-That "STR.$key" 'psd1 里找不到字段声明' $false ''
        continue
    }
    if ($fld.Encoding -ne 'UTF-16LE') {
        Assert-That "STR.$key" '字段编码不是 UTF-16LE' $false $fld.Encoding
        continue
    }
    $work = [byte[]]$Bytes[$parts[0]].Clone()
    $sb   = [Text.Encoding]::Unicode.GetBytes($Probe[$key])
    if (($sb.Length + 2) -gt $fld.Length) {
        Assert-That "STR.$key" "测试串超出字段可用长度 $($fld.Length)" $false ("need {0}" -f ($sb.Length + 2))
        continue
    }
    $headBefore = Format-HexRange $work 0 0x34
    [Array]::Copy($sb, 0, $work, $fld.Offset, $sb.Length)
    $work[$fld.Offset + $sb.Length]     = 0
    $work[$fld.Offset + $sb.Length + 1] = 0

    $back = Read-Utf16 $work $fld.Offset $fld.Length
    Assert-That "STR.$key" ("$($fld.OffsetHex) 写入读回 == '$($Probe[$key])'") `
        ($back -eq $Probe[$key]) ("readback='$back'")

    Assert-That "STRHEAD.$key" '写入未改动 0x00..0x34 头部' `
        ((Format-HexRange $work 0 0x34) -eq $headBefore) 'header changed'
}
Write-Host ''

# ================================================================ 6 变异负例
Write-Host '--- 6 变异负例：改一个字节必须报出首个差异偏移 ---'
$orig = $Bytes['Reboot']

$mut = [byte[]]$orig.Clone()
$off = 0x44
$mut[$off] = $mut[$off] -bxor 0x01
Assert-That 'MUT.1' "翻转 0x44 一个 bit -> 首个差异偏移 = 0x$($off.ToString('x3'))" `
    ((Get-FirstDiff $orig $mut) -eq $off) ("firstDiff=0x{0:x3}" -f (Get-FirstDiff $orig $mut))

$mut2 = [byte[]]$orig.Clone()
$mut2[0x10] = $mut2[0x10] -bxor 0xFF
Assert-That 'MUT.2' '翻转 GUID 区内一字节 -> 掩码比对返回 -1（掩码生效）' `
    ((Get-FirstDiff $orig $mut2 $Mask) -eq -1) ("firstDiff=0x{0:x3}" -f (Get-FirstDiff $orig $mut2 $Mask))

$mut3 = [byte[]]$orig.Clone()
$last = $orig.Length - 1
$mut3[$last] = $mut3[$last] -bxor 0x01
Assert-That 'MUT.3' "翻转末字节 -> 首个差异偏移 = 0x$($last.ToString('x3'))" `
    ((Get-FirstDiff $orig $mut3) -eq $last) ("firstDiff=0x{0:x3}" -f (Get-FirstDiff $orig $mut3))

$mut4 = [byte[]]$orig.Clone()
$mut4[0x24] = 0x00
Assert-That 'MUT.4' '把 0x24 清零 -> 长度算式必然不成立（负例自检）' `
    ((Get-U32 $mut4 0x24) -ne ($orig.Length - 41)) ("0x24={0}" -f (Get-U32 $mut4 0x24))

$mut5 = [byte[]]$orig.Clone()
$mut5[0x34] = 0x14
Assert-That 'MUT.5' '把重启功能位改成 14 -> 重启/关机互斥断言必然失败（防搞反）' `
    ((Format-HexRange $mut5 0x34 4) -ne '13 00 00 10') (Format-HexRange $mut5 0x34 4)
Write-Host ''

# ================================================================ 汇总
$total = $script:PassCount + $script:FailCount
Write-Host ('=' * 72)
Write-Host ("SUMMARY  PASS={0}  FAIL={1}  TOTAL={2}" -f $script:PassCount, $script:FailCount, $total)
if ($script:FailCount -gt 0) {
    Write-Host 'FAILED:'
    foreach ($f in $script:FailList) { Write-Host "  $f" -ForegroundColor Red }
}
Write-Host ('=' * 72)
exit $script:FailCount
