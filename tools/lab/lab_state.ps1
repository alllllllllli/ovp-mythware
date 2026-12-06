#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only state snapshot of a Mythware student host: process, UDP sockets, and the
    teacher IP the client currently believes in.

.DESCRIPTION
    Collects, without changing any host configuration:
      1. StudentMain pid / start time / Responding / working set
      2. Get-NetUDPEndpoint owners for 4705 / 5512 / 4809
      3. a short pktmon capture, parsed locally, from which the recognised teacher IP is
         recovered independently from
             - MESS payload offset +0x0C (the teacher address the client echoes), and
             - the unicast destination of the client's ANNO on 5512
      4. per-flow packet counts inside the capture window

    Emits exactly one line of JSON on stdout and writes the same JSON next to the capture.

    Why pktmon instead of a UDP listener: an ordinary process cannot receive inbound
    unicast/multicast datagrams on these hosts (Windows Firewall drops them - powershell.exe
    has no inbound allow rule, StudentMain.exe has six). pktmon taps NDIS, above the
    firewall, so it sees the traffic without touching firewall configuration.

.PARAMETER Target
    Remote IPv4 address.

.PARAMETER Seconds
    Capture window used to derive the teacher IP. Default 10.

.EXAMPLE
    .\lab_state.ps1 -Target 192.168.100.165

.NOTES
    Part of the Mythware lab harness. Strictly read-only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string]$Target,
    [int]$Seconds = 10,
    [string]$SshKey = "$env:USERPROFILE\.ssh\id_ed25519_mcloud",
    [string]$SshUser = 'admin',
    [string]$OutRoot = (Join-Path $PSScriptRoot 'out'),
    [switch]$KeepArtifacts
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$SshOpts = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=10', '-i', $SshKey)

function ConvertTo-B64Utf16([string]$Text) { [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($Text)) }

function Invoke-Ssh {
    param([string]$Source, [int]$LimitSec = 300)
    $b64 = ConvertTo-B64Utf16 $Source
    $cli = ($SshOpts + @("$SshUser@$Target", "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand $b64")) |
        ForEach-Object { if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'ssh'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.Arguments = $cli -join ' '
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    $ot = $p.StandardOutput.ReadToEndAsync()
    $et = $p.StandardError.ReadToEndAsync()
    $to = -not $p.WaitForExit($LimitSec * 1000)
    if ($to) { try { $p.Kill() } catch { } }
    [pscustomobject]@{ StdOut = $ot.GetAwaiter().GetResult(); StdErr = $et.GetAwaiter().GetResult(); TimedOut = $to; ExitCode = if ($to) { -1 } else { $p.ExitCode } }
}

function Invoke-Scp {
    param([string[]]$ScpArgs, [int]$LimitSec = 300)
    $cli = ($SshOpts + $ScpArgs) | ForEach-Object { if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'scp'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.Arguments = $cli -join ' '
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    $o = $p.StandardOutput.ReadToEnd()
    $e = $p.StandardError.ReadToEnd()
    if (-not $p.WaitForExit($LimitSec * 1000)) { try { $p.Kill() } catch { } }
    [pscustomobject]@{ StdOut = $o; StdErr = $e; ExitCode = $p.ExitCode }
}

# ------------------------------------------------------------------ pcapng reader
function Read-PcapngPackets {
    param([string]$Path)
    $b = [IO.File]::ReadAllBytes($Path)
    $n = $b.Length
    $off = 0
    $res = 6
    $list = New-Object System.Collections.ArrayList
    while ($off + 12 -le $n) {
        $btype = [BitConverter]::ToUInt32($b, $off)
        $blen = [BitConverter]::ToUInt32($b, $off + 4)
        if ($blen -lt 12 -or ($off + $blen) -gt $n) { break }
        if ($btype -eq 1) {
            $p = $off + 16
            $end = $off + $blen - 4
            while ($p + 4 -le $end) {
                $code = [BitConverter]::ToUInt16($b, $p)
                $len = [BitConverter]::ToUInt16($b, $p + 2)
                if ($code -eq 0) { break }
                if ($code -eq 9 -and $len -ge 1) { $res = $b[$p + 4] -band 0x7f }
                $p += 4 + $len + ((4 - ($len % 4)) % 4)
            }
        } elseif ($btype -eq 6) {
            $capLen = [BitConverter]::ToInt32($b, $off + 20)
            if ($capLen -gt 0 -and ($off + 28 + $capLen) -le $n) {
                $data = New-Object byte[] $capLen
                [Array]::Copy($b, $off + 28, $data, 0, $capLen)
                $ts = ([uint64][BitConverter]::ToUInt32($b, $off + 12) -shl 32) -bor [uint64][BitConverter]::ToUInt32($b, $off + 16)
                [void]$list.Add([pscustomobject]@{ Ts = $ts; Data = $data })
            }
        }
        $off += $blen
    }
    [pscustomobject]@{ Packets = $list; TsResol = $res }
}

function Get-UdpPacket {
    <# Ethernet -> IPv4 -> UDP. Returns $null for anything else. #>
    param([byte[]]$Pkt)
    if ($Pkt.Length -lt 42) { return $null }
    $et = ([int]$Pkt[12] -shl 8) -bor [int]$Pkt[13]
    $o = 14
    $guard = 0
    while (($et -eq 0x8100 -or $et -eq 0x88a8) -and $guard -lt 4) {
        if ($Pkt.Length -lt $o + 4) { return $null }
        $et = ([int]$Pkt[$o + 2] -shl 8) -bor [int]$Pkt[$o + 3]
        $o += 4
        $guard++
    }
    if ($et -ne 0x0800) { return $null }
    if ($Pkt.Length -lt $o + 20) { return $null }
    $ihl = ([int]$Pkt[$o] -band 0x0f) * 4
    if ($ihl -lt 20) { return $null }
    if ([int]$Pkt[$o + 9] -ne 17) { return $null }
    if ($Pkt.Length -lt $o + $ihl + 8) { return $null }
    $src = '{0}.{1}.{2}.{3}' -f $Pkt[$o + 12], $Pkt[$o + 13], $Pkt[$o + 14], $Pkt[$o + 15]
    $dst = '{0}.{1}.{2}.{3}' -f $Pkt[$o + 16], $Pkt[$o + 17], $Pkt[$o + 18], $Pkt[$o + 19]
    $u = $o + $ihl
    $sport = ([int]$Pkt[$u] -shl 8) -bor [int]$Pkt[$u + 1]
    $dport = ([int]$Pkt[$u + 2] -shl 8) -bor [int]$Pkt[$u + 3]
    $ulen = ([int]$Pkt[$u + 4] -shl 8) -bor [int]$Pkt[$u + 5]
    $plen = $ulen - 8
    if ($plen -lt 0) { $plen = 0 }
    if (($u + 8 + $plen) -gt $Pkt.Length) { $plen = $Pkt.Length - ($u + 8) }
    $pl = New-Object byte[] ($(if ($plen -lt 0) { 0 } else { $plen }))
    if ($plen -gt 0) { [Array]::Copy($Pkt, $u + 8, $pl, 0, $plen) }
    [pscustomobject]@{ Src = $src; Dst = $dst; Sport = $sport; Dport = $dport; Payload = $pl }
}

function Test-Multicast([string]$Ip) {
    $first = [int]($Ip.Split('.')[0])
    return ($first -ge 224 -and $first -le 239)
}

function Get-PayloadTag {
    param([byte[]]$Payload)
    if ($Payload.Length -lt 4) { return '' }
    return [Text.Encoding]::ASCII.GetString($Payload, 0, 4)
}

function Get-IpAt {
    param([byte[]]$Payload, [int]$Offset)
    if ($Payload.Length -lt $Offset + 4) { return $null }
    return '{0}.{1}.{2}.{3}' -f $Payload[$Offset], $Payload[$Offset + 1], $Payload[$Offset + 2], $Payload[$Offset + 3]
}

# ------------------------------------------------------------------ run
$Stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$Dir = Join-Path (Join-Path $OutRoot $Target) "state_$Stamp"
New-Item -ItemType Directory -Force -Path $Dir | Out-Null

$remote = @"
`$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
`$dir = Join-Path `$env:TEMP 'lab'
New-Item -ItemType Directory -Force -Path `$dir | Out-Null
`$stamp = '$Stamp'

`$state = [ordered]@{}
`$state.host = `$env:COMPUTERNAME
`$state.sampled_at = (Get-Date).ToString('o')
`$state.user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
`$state.student = @(Get-Process -Name StudentMain -ErrorAction SilentlyContinue | ForEach-Object {
    [ordered]@{ pid = `$_.Id; start = `$_.StartTime.ToString('o'); responding = `$_.Responding; ws_mb = [math]::Round(`$_.WorkingSet64 / 1MB, 1); path = `$_.Path }
})
foreach (`$port in 4705, 5512, 4809) {
    `$eps = @(Get-NetUDPEndpoint -LocalPort `$port -ErrorAction SilentlyContinue | ForEach-Object {
        `$pn = try { (Get-Process -Id `$_.OwningProcess -ErrorAction Stop).ProcessName } catch { '?' }
        [ordered]@{ local = (`$_.LocalAddress + ':' + `$_.LocalPort); pid = `$_.OwningProcess; proc = `$pn }
    })
    `$state['udp_' + `$port] = `$eps
}
`$state.ipv4 = @(Get-NetIPAddress -AddressFamily IPv4 | ForEach-Object {
    [ordered]@{ addr = (`$_.IPAddress + '/' + `$_.PrefixLength); ifindex = `$_.InterfaceIndex; alias = `$_.InterfaceAlias }
})
[IO.File]::WriteAllText((Join-Path `$dir ('state_' + `$stamp + '.json')), (`$state | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding(`$false)))

`$warn = @()
`$etl  = Join-Path `$dir ('state_' + `$stamp + '.etl')
`$pcap = Join-Path `$dir ('state_' + `$stamp + '.pcapng')
Remove-Item `$etl,`$pcap -Force -ErrorAction SilentlyContinue
& pktmon filter remove 2>&1 | Out-Null
foreach (`$port in 4705, 5512, 4809) { & pktmon filter add ('lab_' + `$port) -t UDP -p `$port 2>&1 | Out-Null }
`$startOut = (& pktmon start --capture --pkt-size 0 -f `$etl 2>&1 | Out-String)
if (`$LASTEXITCODE -eq 0) {
    `$c0 = Get-Date
    Start-Sleep -Seconds $Seconds
    & pktmon stop 2>&1 | Out-Null
    `$c1 = Get-Date
    & pktmon filter remove 2>&1 | Out-Null
    & pktmon etl2pcap `$etl --out `$pcap 2>&1 | Out-Null
    if (Test-Path `$pcap) {
        `$cap = [ordered]@{ start = `$c0.ToString('o'); stop = `$c1.ToString('o'); seconds = $Seconds; pcap = `$pcap; bytes = (Get-Item `$pcap).Length }
        [IO.File]::WriteAllText((Join-Path `$dir ('state_' + `$stamp + '.cap.json')), (`$cap | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding(`$false)))
        Write-Output ('CAPTURE_OK ' + `$pcap)
    } else { `$warn += 'convert-failed' }
} else {
    `$warn += ('start-failed: ' + (`$startOut -replace '\s+', ' '))
    & pktmon filter remove 2>&1 | Out-Null
}
[IO.File]::WriteAllText((Join-Path `$dir ('state_' + `$stamp + '.warn.json')), ((`$warn -join ';')), (New-Object Text.UTF8Encoding(`$false)))
`$base = ('C:/Users/$SshUser/AppData/Local/Temp/lab/state_' + `$stamp)
Write-Output ('STATE_OK ' + `$base)
"@

$r = Invoke-Ssh -Source $remote -LimitSec ($Seconds + 160)
$lines = @($r.StdOut -split "`r?`n" | Where-Object { $_.Trim() })
if (-not ($lines -match '^STATE_OK')) { throw "Remote state collection failed. stderr=$($r.StdErr) stdout=$($r.StdOut)" }

$TempOut = ($lines | Where-Object { $_ -match '^STATE_OK' } | Select-Object -First 1).Replace('STATE_OK', '').Trim()
$RemoteBase = $TempOut
if (-not $RemoteBase -or $RemoteBase -notmatch '/lab/state_') {
    $probe = Invoke-Ssh -Source 'Write-Output $env:TEMP' -LimitSec 30
    $rt = ($probe.StdOut -split "`r?`n" | Where-Object { $_ -match '^[A-Za-z]:\\' } | Select-Object -First 1)
    $RemoteBase = (($rt -replace '\\', '/') + '/lab/state_') + $Stamp
}

$LocalState = Join-Path $Dir "state_$Stamp.json"
$LocalPcap = Join-Path $Dir "state_$Stamp.pcapng"
$LocalWarn = Join-Path $Dir "state_$Stamp.warn.json"
$LocalCap = Join-Path $Dir "state_$Stamp.cap.json"

foreach ($pair in @(
        @{ remote = "$RemoteBase.json"; local = $LocalState },
        @{ remote = "$RemoteBase.pcapng"; local = $LocalPcap },
        @{ remote = "$RemoteBase.warn.json"; local = $LocalWarn },
        @{ remote = "$RemoteBase.cap.json"; local = $LocalCap })) {
    Invoke-Scp -ScpArgs @('-O', "${SshUser}@${Target}:$($pair.remote)", $pair.local) | Out-Null
}

$state = $null
if (Test-Path -LiteralPath $LocalState) { $state = [IO.File]::ReadAllText($LocalState, [Text.Encoding]::UTF8) | ConvertFrom-Json }
$warnings = New-Object System.Collections.ArrayList
if (Test-Path -LiteralPath $LocalWarn) {
    $w = [IO.File]::ReadAllText($LocalWarn, [Text.Encoding]::UTF8).Trim()
    if ($w) { foreach ($x in ($w -split ';')) { if ($x) { [void]$warnings.Add($x) } } }
}
$capInfo = $null
if (Test-Path -LiteralPath $LocalCap) { $capInfo = [IO.File]::ReadAllText($LocalCap, [Text.Encoding]::UTF8) | ConvertFrom-Json }

# ------------------------------------------------------------------ traffic analysis
$flows = @()
$messHits = @{}
$annoDstHits = @{}
$annoMcastSrc = @{}
$pktCount = 0
$tsresol = $null

if (Test-Path -LiteralPath $LocalPcap) {
    $cap = Read-PcapngPackets -Path $LocalPcap
    $tsresol = $cap.TsResol
    $pktCount = $cap.Packets.Count
    $bucket = @{}
    foreach ($p in $cap.Packets) {
        $u = Get-UdpPacket -Pkt $p.Data
        if (-not $u) { continue }
        $tag = Get-PayloadTag -Payload $u.Payload
        $key = '{0}:{1} -> {2}:{3}' -f $u.Src, $u.Sport, $u.Dst, $u.Dport
        if (-not $bucket.ContainsKey($key)) {
            $bucket[$key] = [pscustomobject]@{ Flow = $key; Src = $u.Src; Dst = $u.Dst; Sport = $u.Sport; Dport = $u.Dport; Count = 0; Tags = @{} }
        }
        $e = $bucket[$key]
        $e.Count++
        if ($tag) { if ($e.Tags.ContainsKey($tag)) { $e.Tags[$tag]++ } else { $e.Tags[$tag] = 1 } }

        if ($tag -eq 'MESS' -and $u.Payload.Length -ge 16) {
            $ip = Get-IpAt -Payload $u.Payload -Offset 12
            if ($ip -and -not (Test-Multicast $ip)) {
                if ($messHits.ContainsKey($ip)) { $messHits[$ip]++ } else { $messHits[$ip] = 1 }
            }
        }
        if ($tag -eq 'ANNO' -and $u.Dport -eq 5512) {
            if (Test-Multicast $u.Dst) {
                $ip = $u.Src
                if ($annoMcastSrc.ContainsKey($ip)) { $annoMcastSrc[$ip]++ } else { $annoMcastSrc[$ip] = 1 }
            } else {
                $ip = $u.Dst
                if ($annoDstHits.ContainsKey($ip)) { $annoDstHits[$ip]++ } else { $annoDstHits[$ip] = 1 }
            }
        }
    }
    $flows = @($bucket.Values | Sort-Object -Property Count -Descending | ForEach-Object {
            [ordered]@{ flow = $_.Flow; src = $_.Src; dst = $_.Dst; sport = $_.Sport; dport = $_.Dport; count = $_.Count; tags = $_.Tags }
        })
}

function Get-TopKey($Table) {
    if (-not $Table -or $Table.Count -eq 0) { return $null }
    return ($Table.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 1).Key
}

$messIp = Get-TopKey $messHits
$annoDstIp = Get-TopKey $annoDstHits
$annoSrcIp = Get-TopKey $annoMcastSrc

$teacher = $null
$agree = $null
if ($messIp -and $annoDstIp) { $teacher = $messIp; $agree = ($messIp -eq $annoDstIp) }
elseif ($messIp) { $teacher = $messIp }
elseif ($annoDstIp) { $teacher = $annoDstIp }
elseif ($annoSrcIp) { $teacher = $annoSrcIp }
if ($messIp -and $annoDstIp -and -not $agree) { [void]$warnings.Add("teacher-ip-disagreement mess=$messIp anno_dst=$annoDstIp") }
if (-not $teacher) { [void]$warnings.Add('teacher-ip-undetermined') }

$toTeacher = 0
$fromTeacher = 0
$mcastAnno = 0
if ($teacher) {
    foreach ($f in $flows) {
        if ($f['dst'] -eq $teacher) { $toTeacher += [int]$f['count'] }
        if ($f['src'] -eq $teacher) { $fromTeacher += [int]$f['count'] }
    }
    if ($annoMcastSrc.ContainsKey($teacher)) { $mcastAnno = $annoMcastSrc[$teacher] }
}

$result = [ordered]@{
    target        = $Target
    host          = if ($state) { $state.host } else { $null }
    sampled_at    = if ($state) { $state.sampled_at } else { $null }
    student       = if ($state -and $state.student -and @($state.student).Count -gt 0) { @($state.student)[0] } else { $null }
    udp           = [ordered]@{
        '4705' = if ($state) { @($state.udp_4705) } else { @() }
        '5512' = if ($state) { @($state.udp_5512) } else { @() }
        '4809' = if ($state) { @($state.udp_4809) } else { @() }
    }
    ipv4          = if ($state) { @($state.ipv4) } else { @() }
    capture       = [ordered]@{
        seconds      = $Seconds
        packets      = $pktCount
        tsresol      = $tsresol
        bytes        = if (Test-Path -LiteralPath $LocalPcap) { (Get-Item $LocalPcap).Length } else { 0 }
        window_start = if ($capInfo) { $capInfo.start } else { $null }
        window_stop  = if ($capInfo) { $capInfo.stop } else { $null }
    }
    teacher       = [ordered]@{
        ip         = $teacher
        mess_0x0c  = $messIp
        anno_dst   = $annoDstIp
        anno_mcast_src = $annoSrcIp
        agree      = $agree
    }
    traffic_to_teacher   = $toTeacher
    traffic_from_teacher = $fromTeacher
    teacher_mcast_anno   = $mcastAnno
    flows         = $flows
    warnings      = @($warnings)
    artifacts     = [ordered]@{ dir = $Dir; state_json = $LocalState; pcapng = $LocalPcap }
}

if (-not $KeepArtifacts) {
    Invoke-Ssh -Source "Remove-Item -LiteralPath (Join-Path `$env:TEMP 'lab\state_$Stamp.etl'),(Join-Path `$env:TEMP 'lab\state_$Stamp.pcapng') -Force -ErrorAction SilentlyContinue; Write-Output 'cleaned'" -LimitSec 30 | Out-Null
}

$json = $result | ConvertTo-Json -Depth 8 -Compress
[IO.File]::WriteAllText((Join-Path $Dir "state_$Stamp.result.json"), $json, $Utf8NoBom)
Write-Output $json
