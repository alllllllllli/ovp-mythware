# diag_mcast.ps1 — 组播收/发诊断（一次性实验脚本）
# 目的：确认在这台多网卡机器上，如何真正收到 225.2.2.1 的教师 ANNO，以及把伪造包从
#       192.168.100.157 这块网卡发出去（默认路由可能把它扔到别的网卡）。
param(
    [string]$Group     = '225.2.2.1',
    [int]$Port         = 5512,
    [string]$LocalIp   = '192.168.100.157',
    [int]$ListenSec    = 12
)
$ErrorActionPreference = 'Continue'
function Out([string]$s) { Write-Host $s }

$ipAddr = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -eq $LocalIp }
if (-not $ipAddr) { throw "找不到 $LocalIp" }
$ifIndex = $ipAddr.InterfaceIndex
Out "[info] $LocalIp 在 InterfaceIndex=$ifIndex ($($ipAddr.InterfaceAlias))"

$grp = [System.Net.IPAddress]::Parse($Group)
$udp = New-Object System.Net.Sockets.UdpClient
$udp.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket,
                            [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
$udp.Client.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, $Port)))
$udp.Client.ReceiveTimeout = 100
Out "[ok] bind 0.0.0.0:$Port"

# 1) 指定组播出口网卡（多网卡必须）
try {
    $udp.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP,
        [System.Net.Sockets.SocketOptionName]::MulticastInterface,
        [System.BitConverter]::GetBytes($ifIndex))
    Out "[ok] MulticastInterface = ifIndex $ifIndex (byte[])"
} catch { Out "[warn] MulticastInterface(byte[]) 失败: $($_.Exception.Message)" }

# 2) 加入组播（用 ifIndex 版 MulticastOption）
try {
    $mopt = New-Object System.Net.Sockets.MulticastOption($grp, $ifIndex)
    $udp.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP,
                                [System.Net.Sockets.SocketOptionName]::AddMembership, $mopt)
    Out "[ok] join $Group on ifIndex $ifIndex"
} catch { Out "[warn] join(ifIndex) 失败: $($_.Exception.Message)" }

$udp.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP,
                            [System.Net.Sockets.SocketOptionName]::MulticastTimeToLive, 2)

$ep = New-Object System.Net.IPEndPoint($grp, $Port)
$remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)

# 3) 收 12 秒，统计来自真实教师的 ANNO
Out "[info] 监听 $ListenSec 秒，统计组播收包…"
$t0 = Get-Date
$rx = @{}
$first = @()
while (((Get-Date) - $t0).TotalSeconds -lt $ListenSec) {
    try {
        $d = $udp.Receive([ref]$remote)
        $tag = if ($d.Length -ge 4) { [Text.Encoding]::ASCII.GetString($d, 0, 4) } else { '?' }
        $k = "$($remote.Address)/$tag/$($d.Length)"
        if (-not $rx.ContainsKey($k)) { $rx[$k] = 0; if ($first.Count -lt 6) { $first += ("{0}  {1}:{2} len={3} tag={4}" -f ((Get-Date)-$t0).TotalSeconds, $remote.Address, $remote.Port, $d.Length, $tag) } }
        $rx[$k]++
    } catch { }
}
Out "[result] 收到 $((($rx.Values) | Measure-Object -Sum).Sum) 帧:"
foreach ($k in $rx.Keys) { Out ("   {0,-34} x{1}" -f $k, $rx[$k]) }
foreach ($f in $first) { Out "   $f" }

# 4) 发 5 份教师 ANNO（+0x14 = LocalIp），看是否回环收到
$tpl = '41 4e 4e 4f 01 00 00 00 01 00 00 00 00 00 00 00 00 00 00 00 c0 a8 64 6c 68 5e 19 00 00 00 00 00 00 00 00 00 01 00 00 00 f8 5c 19 00 74 7a 22 06 ca 01 0d 00 9c 5c 19 00 d0 5e 19 00 76 f0 7b 6f 03 00 00 80 ec 14 55 00' -split '\s+'
$anno = New-Object byte[] 72
for ($i = 0; $i -lt 72; $i++) { $anno[$i] = [Convert]::ToByte($tpl[$i], 16) }
[Array]::Copy([System.Net.IPAddress]::Parse($LocalIp).GetAddressBytes(), 0, $anno, 0x14, 4)
for ($i = 0; $i -lt 5; $i++) { [void]$udp.Send($anno, 72, $ep); Start-Sleep -Milliseconds 100 }
Out "[info] 已发 5 份 ANNO，等 3 秒看回环…"
$t0 = Get-Date; $loop = 0
while (((Get-Date) - $t0).TotalSeconds -lt 3) {
    try { $d = $udp.Receive([ref]$remote); $loop++ } catch { }
}
Out "[result] 发送后收到 $loop 帧（含本机回环）"
$udp.Close()
