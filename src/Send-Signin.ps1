<#
.SYNOPSIS
    极域(Mythware) 学生机签到请求发送器

.DESCRIPTION
    向教师机的 UDP 4705 发送「姓名/身份」事务报文，完成签到。

    协议不是猜的 —— 2026-12-05 在真实教室环境
    （教师机 192.168.100.108，学生机 192.168.100.165 / .198，极域 2.07.0.13488）
    抓到的实际签到流量逐字节还原，并对两种报文做了「构造结果 == 抓包原文」的自校验。

.PARAMETER Teacher
    教师机 IP。极域默认以组播 224.50.50.42 通告，但点名/签到走单播，填教师机实际 IP。

.PARAMETER StudentId
    学号（对应签到框「学号」）。

.PARAMETER Name
    姓名（对应签到框「姓名」）。学号不在教师名单里时必须提供，即「访客签到」。

.PARAMETER Mode
    probe  只查学号（sub=4），教师会回 sub=5 表示"学号不存在，请用姓名签到"
    signin 提交学号+姓名（sub=6），这是真正完成签到的那一步

.PARAMETER WaitSeconds
    等待教师 TRMC 回执的秒数，默认 3。

.EXAMPLE
    .\Send-Signin.ps1 -Teacher 192.168.100.108 -StudentId 2025001 -Name TESTUSER

.EXAMPLE
    .\Send-Signin.ps1 -Teacher 192.168.100.108 -StudentId 2025001 -Mode probe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Teacher,
    [Parameter(Mandatory = $true)][string]$StudentId,
    [string]$Name,
    [ValidateSet('probe', 'signin')][string]$Mode = 'signin',
    [double]$WaitSeconds = 3,
    [switch]$Quiet,
    # 只把构造出的报文写成 hex 文件然后退出（用于逐字节自校验，不发送）
    [string]$DumpPacket,
    # 自校验用：固定 GUID（32 位 hex），让构造结果可与抓包原文直接比对
    [string]$FixedGuid,
    # 自校验用：覆盖本机出口 IP（默认自动探测）
    [string]$LocalIpOverride,
    # 同一报文重复发送份数（极域原程序对每个 Name 事务连发 4 份，默认照做）
    [int]$Repeat = 4
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- 常量
$MAGIC        = [byte[]](0x44, 0x4D, 0x4F, 0x43)   # 'DMOC'
$VERSION      = [BitConverter]::GetBytes([uint32]0x00010000)
$CONST_4E20   = [BitConverter]::GetBytes([uint32]0x00004E20)
$CLASS_CMD    = [BitConverter]::GetBytes([uint32]0x00000200)
$CMD_NAME     = [BitConverter]::GetBytes([uint32]0x0000001B)
$SUB_PROBE    = [BitConverter]::GetBytes([uint32]4)
$SUB_SIGNIN   = [BitConverter]::GetBytes([uint32]6)
$PORT         = 4705

$SID_FIELD  = 128    # 学号字段字节数
$NAME_FIELD = 256    # 姓名字段字节数

function Write-Log([string]$msg) { if (-not $Quiet) { Write-Host $msg } }

# ---------------------------------------------------------------- 本机出口 IP
function Get-LocalIpTowards([string]$target) {
    $s = New-Object System.Net.Sockets.Socket(
        [System.Net.Sockets.AddressFamily]::InterNetwork,
        [System.Net.Sockets.SocketType]::Dgram,
        [System.Net.Sockets.ProtocolType]::Udp)
    try {
        $s.Connect([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($target), $PORT))
        return ([System.Net.IPEndPoint]$s.LocalEndPoint).Address.GetAddressBytes()
    } finally { $s.Close() }
}

# ---------------------------------------------------------------- 定长 UTF-16LE
function ConvertTo-FixedUtf16([string]$text, [int]$fieldLen) {
    if ($null -eq $text) { $text = '' }
    $raw = [Text.Encoding]::Unicode.GetBytes($text)
    $maxChars = ($fieldLen / 2) - 1
    if ($raw.Length -gt ($maxChars * 2)) {
        $raw = $raw[0..(($maxChars * 2) - 1)]
    }
    $buf = New-Object byte[] $fieldLen
    [Array]::Copy($raw, $buf, $raw.Length)
    return $buf
}

# ---------------------------------------------------------------- 构造报文
function New-NamePacket {
    param(
        [byte[]]$LocalIp,
        [string]$Sub,          # 'probe' | 'signin'
        [string]$StudentId,
        [string]$StudentName,
        [byte[]]$Guid          # 可选；不传则随机
    )

    # 直接用 MemoryStream 铺 payload，避免 PowerShell 的 Object[] 隐式转换问题
    $bs = New-Object System.IO.MemoryStream
    $w32 = { param($v) $b = [BitConverter]::GetBytes([uint32]$v); $bs.Write($b, 0, 4) }

    if ($Sub -eq 'probe') {
        # 实测 202 字节：u32(0) + IP(4) + u32(1) + 学号[128] + tail(2)
        & $w32 0
        $bs.Write($LocalIp, 0, 4)
        & $w32 1
        $f = ConvertTo-FixedUtf16 $StudentId $SID_FIELD
        $bs.Write($f, 0, $f.Length)
        $bs.Write([byte[]]@(0x00, 0x22), 0, 2)
    }
    elseif ($Sub -eq 'signin') {
        # 实测 450 字节：IP(4) + 学号[128] + 姓名[256] + tail(2)
        $bs.Write($LocalIp, 0, 4)
        $f1 = ConvertTo-FixedUtf16 $StudentId $SID_FIELD
        $bs.Write($f1, 0, $f1.Length)
        $f2 = ConvertTo-FixedUtf16 $StudentName $NAME_FIELD
        $bs.Write($f2, 0, $f2.Length)
        $bs.Write([byte[]]@(0x00, 0x70), 0, 2)
    }
    else { throw "未知子命令: $Sub" }

    $body = $bs.ToArray()
    $total = 0x3C + $body.Length
    if ($null -eq $Guid -or $Guid.Length -ne 16) {
        $Guid = New-Object byte[] 16
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($Guid); $rng.Dispose()
    }

    $ms = New-Object System.IO.MemoryStream
    $ms.Write($MAGIC, 0, 4)
    $ms.Write($VERSION, 0, 4)
    $ms.Write([BitConverter]::GetBytes([uint32]($total - 0x1C)), 0, 4)
    $ms.Write($Guid, 0, 16)
    $ms.Write($CONST_4E20, 0, 4)
    $ms.Write($LocalIp, 0, 4)
    $ms.Write([BitConverter]::GetBytes([uint32]($total - 0x29)), 0, 4)
    $ms.Write([BitConverter]::GetBytes([uint32]($total - 0x29)), 0, 4)
    $ms.Write($CLASS_CMD, 0, 4)
    $ms.Write([byte[]]::new(4), 0, 4)
    $ms.Write($CMD_NAME, 0, 4)
    if ($Sub -eq 'probe') { $ms.Write($SUB_PROBE, 0, 4) } else { $ms.Write($SUB_SIGNIN, 0, 4) }
    $b = $body
    $ms.Write($b, 0, $b.Length)

    [pscustomobject]@{
        Bytes = $ms.ToArray()
        Guid  = $Guid
    }
}

# ---------------------------------------------------------------- 主流程
if ($LocalIpOverride) {
    $localIp = [System.Net.IPAddress]::Parse($LocalIpOverride).GetAddressBytes()
} else {
    $localIp = Get-LocalIpTowards $Teacher
}
Write-Log ("[info] 本机出口 IP = {0}, 目标教师机 = {1}:{2}" -f (($localIp -join '.')), $Teacher, $PORT)

# 自校验模式：用指定 GUID 构造并导出 hex，不发送
if ($DumpPacket) {
    $g = $null
    if ($FixedGuid) {
        $g = New-Object byte[] 16
        for ($i = 0; $i -lt 16; $i++) { $g[$i] = [Convert]::ToByte($FixedGuid.Substring($i * 2, 2), 16) }
    }
    $pkt = New-NamePacket -LocalIp $localIp -Sub $Mode -StudentId $StudentId -StudentName $Name -Guid $g
    $hex = ($pkt.Bytes | ForEach-Object { $_.ToString('x2') }) -join ''
    [IO.File]::WriteAllText($DumpPacket, $hex, (New-Object Text.UTF8Encoding($false)))
    Write-Log ("[dump] {0} 字节 -> {1}" -f $pkt.Bytes.Length, $DumpPacket)
    exit 0
}

$pkt = New-NamePacket -LocalIp $localIp -Sub $Mode -StudentId $StudentId -StudentName $Name
Write-Log ("[{0}] 报文 {1} 字节  GUID={2}" -f $Mode, $pkt.Bytes.Length, ([BitConverter]::ToString($pkt.Guid) -replace '-', '').ToLower())

$udp = New-Object System.Net.Sockets.UdpClient
try {
    $udp.Client.ReceiveTimeout = [int]($WaitSeconds * 1000)
    $ep = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Parse($Teacher), $PORT)

    # 极域原程序对同一报文连发 4 次（抓包实证：202B 探针与 450B 签到都是 4 份同 GUID 副本）。
    # 这里照做，提高丢包环境下的到达率。
    $reps = [Math]::Max(1, $Repeat)
    for ($i = 0; $i -lt $reps; $i++) {
        [void]$udp.Send($pkt.Bytes, $pkt.Bytes.Length, $ep)
        if ($i -lt $reps - 1) { Start-Sleep -Milliseconds 40 }
    }
    Write-Log ("[send] 已发送 {0} 份，等待回执..." -f $reps)

    $remote = [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, 0)
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    $acked = $false
    while ((Get-Date) -lt $deadline) {
        try { $resp = $udp.Receive([ref]$remote) }
        catch { break }   # 超时

        $tag = [Text.Encoding]::ASCII.GetString($resp, 0, 4)
        if ($tag -eq 'TRMC' -and $resp.Length -ge 0x1C) {
            $g = $resp[0x0C..0x1B]
            if ([BitConverter]::ToString($g) -eq [BitConverter]::ToString($pkt.Guid)) {
                Write-Log ("[recv] TRMC 回执 from {0}" -f $remote.Address)
                $acked = $true
                break
            }
        }
        elseif ($tag -eq 'DMOC' -and $resp.Length -ge 0x3C) {
            $sub = [BitConverter]::ToUInt32($resp, 0x38)
            Write-Log ("[recv] 教师下发 DMOC sub={0} len={1}" -f $sub, $resp.Length)
            if ($Mode -eq 'probe' -and $sub -eq 5) {
                Write-Log "[note] 教师回：学号不在名单中 —— 需要带 -Name 用 signin 模式（访客签到）"
                $acked = $true
                break
            }
        }
    }
} finally { $udp.Close() }

if ($acked) { Write-Log "[ok] 教师已确认"; exit 0 }
else { Write-Log "[warn] 未收到教师回执（教师未在签到 / 网络不通 / 端口被挡）"; exit 3 }
