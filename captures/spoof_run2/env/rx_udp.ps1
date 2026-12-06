param(
    [Parameter(Mandatory=$true)][int]$Port,
    [double]$Seconds = 8.0,
    [Parameter(Mandatory=$true)][string]$Out,
    [string]$Ready = '',
    [string]$Multicast = '',
    [string]$IfIp = '',
    [string]$Label = 'powershell'
)
# Corrected receiver: one long-lived blocking Receive with a receive timeout.
# The previous BeginReceive/timeout loop left orphaned pending receives behind on
# every 400 ms tick; those orphans consumed datagrams that arrived seconds later.
$ErrorActionPreference = 'Stop'
$sw = [Diagnostics.Stopwatch]::StartNew()

$u = New-Object System.Net.Sockets.UdpClient
$u.Client.ExclusiveAddressUse = $true          # fail loudly if someone else holds the port
try { $u.Client.ReceiveBufferSize = 4 * 1024 * 1024 } catch {}
$u.Client.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, $Port)))

$joined = $false
if ($Multicast) {
    if ($IfIp) { $u.JoinMulticastGroup([System.Net.IPAddress]::Parse($Multicast), [System.Net.IPAddress]::Parse($IfIp)) }
    else       { $u.JoinMulticastGroup([System.Net.IPAddress]::Parse($Multicast)) }
    $joined = $true
}

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add(([ordered]@{
    kind='rx-start'; label=$Label; pid=$PID; program='powershell.exe'; port=$Port
    bound="$($u.Client.LocalEndPoint)"; joined=$joined; exclusive=$true
    recvTimeoutMs=400
    t=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000.0
    iso=(Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fff')
} | ConvertTo-Json -Compress))

if ($Ready) {
    [IO.File]::WriteAllText($Ready, (@{ ready=$true; bound="$($u.Client.LocalEndPoint)"; pid=$PID } | ConvertTo-Json -Compress), (New-Object Text.UTF8Encoding($false)))
}

$u.Client.ReceiveTimeout = 400
$ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
$n = 0
while ($sw.Elapsed.TotalSeconds -lt $Seconds) {
    try {
        $data = $u.Receive([ref]$ep)
    } catch [System.Net.Sockets.SocketException] {
        if ($_.Exception.SocketErrorCode -eq 'TimedOut') { continue }
        $lines.Add(([ordered]@{ kind='error'; err=$_.Exception.Message } | ConvertTo-Json -Compress))
        break
    }
    $n++
    $hex = if ($data -and $data.Length -gt 0) { ([BitConverter]::ToString($data)).Replace('-','').ToLowerInvariant() } else { '' }
    $lines.Add(([ordered]@{
        kind='rx'; n=$n
        t=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()/1000.0
        iso=(Get-Date).ToString('yyyy-MM-ddTHH:mm:ss.fff')
        src="$($ep.Address):$($ep.Port)"; len=$data.Length; hex=$hex
    } | ConvertTo-Json -Compress))
}
$lines.Add(([ordered]@{ kind='rx-end'; label=$Label; count=$n } | ConvertTo-Json -Compress))
[IO.File]::WriteAllLines($Out, $lines, (New-Object Text.UTF8Encoding($false)))
$u.Close()
Write-Output "RX label=$Label count=$n"
