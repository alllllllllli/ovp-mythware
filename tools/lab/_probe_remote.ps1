# _probe_remote.ps1 -- read-only feasibility probe for Mythware lab hosts.
# Output: UTF-8 JSON on stdout. No state is modified.
$ErrorActionPreference = 'Continue'
$out = [ordered]@{}
$out.host = $env:COMPUTERNAME
$out.when = (Get-Date).ToString('o')

# --- identity / privilege ---
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    $out.isAdmin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $out.user = $id.Name
} catch { $out.isAdmin = $null; $out.user = "$($_.Exception.Message)" }

# --- IPv4 addresses ---
try {
    $out.ipv4 = @(Get-NetIPAddress -AddressFamily IPv4 |
        Select-Object IPAddress, InterfaceIndex, InterfaceAlias, PrefixLength, PrefixOrigin |
        ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength) if=$($_.InterfaceIndex) $($_.InterfaceAlias) origin=$($_.PrefixOrigin)" })
} catch { $out.ipv4 = @("ERR: $($_.Exception.Message)") }

# --- adapters ---
try {
    $out.adapters = @(Get-NetAdapter | Select-Object Name, InterfaceIndex, ifIndex, Status, LinkSpeed, MacAddress |
        ForEach-Object { "$($_.Name) idx=$($_.ifIndex) idx2=$($_.InterfaceIndex) status=$($_.Status) speed=$($_.LinkSpeed) mac=$($_.MacAddress)" })
} catch { $out.adapters = @("ERR: $($_.Exception.Message)") }

# --- StudentMain process ---
try {
    $out.student = @(Get-Process -Name StudentMain -ErrorAction SilentlyContinue | ForEach-Object {
        "$($_.Id) start=$($_.StartTime.ToString('o')) resp=$($_.Responding) ws=$([math]::Round($_.WorkingSet64/1MB,1))MB path=$($_.Path)"
    })
    if ($out.student.Count -eq 0) { $out.student = @('<none>') }
} catch { $out.student = @("ERR: $($_.Exception.Message)") }

# --- UDP endpoints of interest ---
foreach ($p in 4705, 5512, 4809) {
    try {
        $eps = @(Get-NetUDPEndpoint -LocalPort $p -ErrorAction Stop | ForEach-Object {
            $pn = try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { '?' }
            "$($_.LocalAddress):$($_.LocalPort) pid=$($_.OwningProcess) proc=$pn"
        })
        if ($eps.Count -eq 0) { $eps = @('<free>') }
        $out["udp_$p"] = $eps
    } catch { $out["udp_$p"] = @("ERR: $($_.Exception.Message)") }
}

# --- bind tests (each socket is closed immediately) ---
function Test-Bind {
    param([string]$Addr, [int]$Port, [bool]$Reuse = $false)
    $res = [ordered]@{ addr = $Addr; port = $Port; reuse = $Reuse; ok = $false; error = $null; errno = $null }
    $u = $null
    try {
        $u = New-Object System.Net.Sockets.UdpClient
        if ($Reuse) {
            $u.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket,
                                      [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
        }
        $ip = if ($Addr -eq 'any') { [System.Net.IPAddress]::Any } else { [System.Net.IPAddress]::Parse($Addr) }
        $u.Client.Bind((New-Object System.Net.IPEndPoint($ip, $Port)))
        $res.ok = $true
        $l = $u.Client.LocalEndPoint
        $res.error = "bound=$l"
    } catch {
        $res.error = $_.Exception.Message
        $ex = $_.Exception
        while ($ex) {
            if ($ex -is [System.Net.Sockets.SocketException]) { $res.errno = [int]$ex.SocketErrorCode; break }
            $ex = $ex.InnerException
        }
    } finally { if ($u) { try { $u.Close() } catch {} } }
    return [pscustomobject]$res
}

$out.bind = @()
foreach ($port in 4705, 5512) {
    $out.bind += Test-Bind -Addr 'any' -Port $port
    $out.bind += Test-Bind -Addr 'any' -Port $port -Reuse $true
    foreach ($a in @($out.ipv4 | Where-Object { $_ -match '^(\d+\.\d+\.\d+\.\d+)/' } | ForEach-Object { ($_ -split '/')[0] })) {
        if ($a -eq '127.0.0.1') { continue }
        $out.bind += Test-Bind -Addr $a -Port $port
    }
}
$out.bind = @($out.bind | ForEach-Object {
    "{0}:{1} reuse={2} ok={3} errno={4} msg={5}" -f $_.addr, $_.port, $_.reuse, $_.ok, $_.errno, $_.error
})

# --- multicast join test on 225.2.2.1 ---
$out.mcast = @()
$ifIndexes = @()
try {
    $ifIndexes = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } |
                   Select-Object -ExpandProperty InterfaceIndex -Unique)
} catch {}
foreach ($idx in $ifIndexes) {
    foreach ($grp in '225.2.2.1', '239.255.255.250') {
        $u = $null
        $line = "if=$idx grp=$grp "
        try {
            $u = New-Object System.Net.Sockets.UdpClient
            $u.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket,
                                      [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
            $u.Client.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)))
            $u.JoinMulticastGroup([System.Net.IPAddress]::Parse($grp), $idx)
            $line += 'JOIN_OK'
        } catch {
            $line += "JOIN_FAIL: $($_.Exception.Message)"
        } finally { if ($u) { try { $u.Close() } catch {} } }
        $out.mcast += $line
    }
}
# also test a MulticastOption object and a listen-on-5512-multicast attempt
foreach ($idx in $ifIndexes) {
    $u = $null
    $line = "if=$idx MulticastOption+listen5512 "
    try {
        $u = New-Object System.Net.Sockets.UdpClient
        $u.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::Socket,
                                  [System.Net.Sockets.SocketOptionName]::ReuseAddress, $true)
        $u.Client.Bind((New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 5512)))
        $mo = New-Object System.Net.Sockets.MulticastOption([System.Net.IPAddress]::Parse('225.2.2.1'), $idx)
        $u.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP,
                                  [System.Net.Sockets.SocketOptionName]::AddMembership, $mo)
        $line += 'BIND5512_JOIN_OK'
    } catch {
        $line += "FAIL: $($_.Exception.Message)"
    } finally { if ($u) { try { $u.Close() } catch {} } }
    $out.mcast += $line
}

# --- tooling availability ---
$out.tools = [ordered]@{}
try { $out.tools.pktmon = (pktmon --version 2>&1 | Out-String).Trim() } catch { $out.tools.pktmon = "ERR: $($_.Exception.Message)" }
foreach ($n in 'netsh', 'netstat', 'tshark', 'dumpcap', 'sc', 'schtasks', 'wevtutil') {
    $c = Get-Command $n -ErrorAction SilentlyContinue
    $out.tools[$n] = if ($c) { $c.Source } else { '<absent>' }
}
try {
    $out.tools.netsh_probe = (netsh interface ipv4 show interfaces 2>&1 | Out-String).Trim().Split("`n")[0..2] -join ' | '
} catch { $out.tools.netsh_probe = "ERR: $($_.Exception.Message)" }

# --- multicast group membership currently configured ---
try {
    $out.mcast_groups = @(Get-NetIPInterface -AddressFamily IPv4 | Select-Object InterfaceIndex, InterfaceAlias |
        ForEach-Object { "$($_.InterfaceIndex) $($_.InterfaceAlias)" })
} catch { $out.mcast_groups = @() }

# --- write output file and print JSON ---
$json = $out | ConvertTo-Json -Depth 6
$dst = Join-Path $env:TEMP 'lab_probe.json'
[IO.File]::WriteAllText($dst, $json, (New-Object Text.UTF8Encoding($false)))
Write-Output $json
