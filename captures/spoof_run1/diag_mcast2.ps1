# diag_mcast2.ps1 — 组播接收三种写法对比（一次性实验脚本）
param(
    [string]$Group = '225.2.2.1',
    [int]$Port = 5512,
    [string]$LocalIp = '192.168.100.157',
    [int]$EachSec = 8
)
$ErrorActionPreference = 'Continue'
function Out([string]$s) { Write-Host $s }
$grp = [System.Net.IPAddress]::Parse($Group)
$local = [System.Net.IPAddress]::Parse($LocalIp)

function Test-Variant([string]$name, [scriptblock]$setup, [scriptblock]$teardown) {
    Out "===== 变体 $name ====="
    $sock = $null
    try { $sock = & $setup } catch { Out "  [fail] setup: $($_.Exception.Message)"; return }
    $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $cnt = 0; $srcs = @{}
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt $EachSec) {
        try {
            $d = $sock.Receive([ref]$remote)
            $cnt++; $k = $remote.Address.ToString(); $srcs[$k] = 1 + ($srcs[$k] -as [int])
        } catch { }
    }
    Out "  收到 $cnt 帧；源: $(($srcs.Keys | ForEach-Object { "$_ x$($srcs[$_])" }) -join ', ')"
    if ($teardown) { & $teardown $sock }
    try { $sock.Close() } catch { }
}

# A: UdpClient 绑 wildcard + JoinMulticastGroup(group) 无接口参数
Test-Variant 'A  JoinMulticastGroup(grp)' {
    $u = New-Object System.Net.Sockets.UdpClient
    $u.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
    $u.Client.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, $Port)))
    $u.Client.ReceiveTimeout = 100
    $u.JoinMulticastGroup($grp) | Out-Null
    Out "  join ok (default iface)"
    $u
}

# B: Socket 绑 wildcard + IP_ADD_MEMBERSHIP with MulticastOption(grp, localIp)
Test-Variant 'B  AddMembership(grp, 192.168.100.157)' {
    $s = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::InterNetwork,
        [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
    $s.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
    $s.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, $Port)))
    $s.ReceiveTimeout = 100
    $mo = New-Object System.Net.Sockets.MulticastOption($grp, $local)
    $s.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]::AddMembership, $mo)
    Out "  AddMembership ok (by local ip)"
    $s
}

# C: Socket 绑具体 IP:5512 + AddMembership(grp, localIp) + 显式 IP_MULTICAST_IF(ifIndex)
Test-Variant 'C  bind 157 + membership + MulticastInterface(ifIndex)' {
    $s = New-Object System.Net.Sockets.Socket([System.Net.Sockets.AddressFamily]::InterNetwork,
        [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
    $s.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket, [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
    $s.Bind((New-Object System.Net.IPEndPoint($local, $Port)))
    $s.ReceiveTimeout = 100
    $s.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]::MulticastInterface, 14)
    $mo = New-Object System.Net.Sockets.MulticastOption($grp, $local)
    $s.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]::AddMembership, $mo)
    Out "  ok"
    $s
}
Out "[done]"
