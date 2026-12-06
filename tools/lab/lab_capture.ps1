#Requires -Version 5.1
<#
.SYNOPSIS
    Capture UDP traffic on a remote Mythware lab host with pktmon and fetch the pcapng.

.DESCRIPTION
    Starts a pktmon capture filtered to -Ports (default 4705/5512/4809) for -Seconds,
    converts the ETL to pcapng with pktmon etl2pcap, computes size/sha256 on the remote
    side, and copies both the pcapng and a meta JSON back to the local machine.

    pktmon captures at the NDIS layer, i.e. BEFORE Windows Filtering Platform, so the
    capture is not affected by the inbound firewall rules that drop datagrams destined
    to non-whitelisted processes (see findings.md).

    Timestamps: pktmon's pcapng interface block advertises if_tsresol; on
    10.0.19041.2193 it is 10^-6 (microseconds) and the absolute values decode to correct
    wall-clock time. Consumers must read if_tsresol rather than assuming a unit.

.PARAMETER Target
    Remote IPv4 address.

.PARAMETER Seconds
    Capture duration. Default 20.

.PARAMETER OutFile
    Local pcapng path. Default <OutRoot>\<target>\<stamp>\capture_<stamp>.pcapng

.PARAMETER Ports
    UDP ports to filter. Default 4705,5512,4809

.EXAMPLE
    .\lab_capture.ps1 -Target 192.168.100.165 -Seconds 10

.NOTES
    Leaves no filters behind: pktmon filters are removed at the end of the capture.
    Refuses to start if another pktmon capture session is already running.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string]$Target,
    [int]$Seconds = 20,
    [string]$OutFile,
    [int[]]$Ports = @(4705, 5512, 4809),
    [string]$SshKey = "$env:USERPROFILE\.ssh\id_ed25519_mcloud",
    [string]$SshUser = 'admin',
    [string]$OutRoot = (Join-Path $PSScriptRoot 'out'),
    [switch]$KeepRemote
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$SshOpts = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=10', '-i', $SshKey)

function Write-Step([string]$Message) { Write-Host "[lab_capture] $Message" }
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

function Get-PcapngInfo {
    <# Minimal pcapng block walker: packet count + interface timestamp resolution. #>
    param([string]$Path)
    $b = [IO.File]::ReadAllBytes($Path)
    $n = $b.Length
    $off = 0
    $pkts = 0
    $tsresol = @()
    while ($off + 12 -le $n) {
        $btype = [BitConverter]::ToUInt32($b, $off)
        $blen = [BitConverter]::ToUInt32($b, $off + 4)
        if ($blen -lt 12 -or ($off + $blen) -gt $n) { break }
        if ($btype -eq 1) {
            # IDB: linktype(2) reserved(2) snaplen(4) then options; option code 9 = if_tsresol
            $p = $off + 16
            $end = $off + $blen - 4
            $res = 6
            while ($p + 4 -le $end) {
                $code = [BitConverter]::ToUInt16($b, $p)
                $len = [BitConverter]::ToUInt16($b, $p + 2)
                if ($code -eq 0) { break }
                if ($code -eq 9 -and $len -ge 1) { $res = $b[$p + 4] -band 0x7f }
                $p += 4 + $len + ((4 - ($len % 4)) % 4)
            }
            $tsresol += $res
        } elseif ($btype -eq 6) {
            $pkts++
        }
        $off += $blen
    }
    [pscustomobject]@{ Packets = $pkts; TimestampResolutions = $tsresol; Bytes = $n }
}

# ---------------------------------------------------------------- paths
$Stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
if (-not $OutFile) {
    $dir = Join-Path (Join-Path $OutRoot $Target) $Stamp
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $OutFile = Join-Path $dir ("capture_{0}s_{1}.pcapng" -f $Seconds, $Stamp)
} else {
    $OutFile = [IO.Path]::GetFullPath($OutFile)
    New-Item -ItemType Directory -Force -Path ([IO.Path]::GetDirectoryName($OutFile)) | Out-Null
}
$MetaFile = [IO.Path]::ChangeExtension($OutFile, '.meta.json')

Write-Step "target=$Target seconds=$Seconds ports=$($Ports -join ',')"

$filterLines = ($Ports | ForEach-Object { "& pktmon filter add ('lab_' + $_) -t UDP -p $_ 2>&1 | Out-Null" }) -join "`n"
$PortsText = $Ports -join ','

$remote = @"
`$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
`$dir = Join-Path `$env:TEMP 'lab'
New-Item -ItemType Directory -Force -Path `$dir | Out-Null
`$etl  = Join-Path `$dir 'capture_$Stamp.etl'
`$pcap = Join-Path `$dir 'capture_$Stamp.pcapng'
Remove-Item `$etl,`$pcap -Force -ErrorAction SilentlyContinue

`$preexisting = (& pktmon filter list 2>&1 | Out-String)
& pktmon filter remove 2>&1 | Out-Null
$filterLines

`$startOut = (& pktmon start --capture --pkt-size 0 -f `$etl 2>&1 | Out-String)
if (`$LASTEXITCODE -ne 0) {
    & pktmon filter remove 2>&1 | Out-Null
    Write-Output ('START_FAILED ' + (`$startOut -replace '\s+', ' '))
    exit 4
}
`$t0 = Get-Date
Write-Output ('CAPTURE_START ' + `$t0.ToString('o'))
Start-Sleep -Seconds $Seconds
& pktmon stop 2>&1 | Out-Null
`$t1 = Get-Date
Write-Output ('CAPTURE_STOP ' + `$t1.ToString('o'))
& pktmon filter remove 2>&1 | Out-Null

if (-not (Test-Path `$etl)) { Write-Output 'NO_ETL'; exit 5 }
`$etlSize = (Get-Item `$etl).Length
`$conv = (& pktmon etl2pcap `$etl --out `$pcap 2>&1 | Out-String)
if (-not (Test-Path `$pcap)) { Write-Output ('CONVERT_FAILED ' + (`$conv -replace '\s+',' ')); exit 6 }

`$bytes = [IO.File]::ReadAllBytes(`$pcap)
`$sha = [BitConverter]::ToString((New-Object Security.Cryptography.SHA256Managed).ComputeHash(`$bytes)).Replace('-','').ToLower()
`$meta = [ordered]@{
    host            = `$env:COMPUTERNAME
    ports           = '$PortsText'
    seconds         = $Seconds
    start           = `$t0.ToString('o')
    stop            = `$t1.ToString('o')
    duration_ms     = [int](`$t1 - `$t0).TotalMilliseconds
    etl_bytes       = `$etlSize
    pcap_bytes      = `$bytes.Length
    pcap_sha256     = `$sha
    pcap_path       = `$pcap
    preexisting_filters = (`$preexisting -replace '\s+',' ').Trim()
    pktmon_version  = (Get-Item "`$env:SystemRoot\System32\pktmon.exe").VersionInfo.FileVersion
}
[IO.File]::WriteAllText((Join-Path `$dir 'capture_$Stamp.meta.json'), (`$meta | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding(`$false)))
Write-Output ('CAPTURE_OK pcap=' + `$pcap + ' bytes=' + `$bytes.Length + ' sha256=' + `$sha)
"@

$r = Invoke-Ssh -Source $remote -LimitSec ($Seconds + 180)
$out = ($r.StdOut -split "`r?`n" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() })
Write-Step (($out | Where-Object { $_ -match '^(CAPTURE_|BUSY|START_FAILED|NO_ETL|CONVERT_FAILED)' }) -join ' | ')

if ($out -match '^START_FAILED') { throw "pktmon start failed on $Target (another capture may be running): $($out -match '^START_FAILED')" }
if (-not ($out -match 'CAPTURE_OK')) { throw "Remote capture failed. ssh stderr: $($r.StdErr) stdout: $($r.StdOut)" }

# ---------------------------------------------------------------- fetch
$baseName = Split-Path -Leaf $OutFile
$remoteLab = "C:/Users/$SshUser/AppData/Local/Temp/lab"
$probe = Invoke-Ssh -Source 'Write-Output $env:TEMP' -LimitSec 30
$rt = ($probe.StdOut -split "`r?`n" | Where-Object { $_ -match '^[A-Za-z]:\\' } | Select-Object -First 1)
if ($rt) { $remoteLab = ($rt -replace '\\', '/') + '/lab' }

Write-Step "fetching $remoteLab/capture_$Stamp.pcapng"
$dl = Invoke-Scp -ScpArgs @('-O', "${SshUser}@${Target}:$remoteLab/capture_$Stamp.pcapng", $OutFile)
if ($dl.ExitCode -ne 0) { throw "scp download failed: $($dl.StdErr)" }
$dl2 = Invoke-Scp -ScpArgs @('-O', "${SshUser}@${Target}:$remoteLab/capture_$Stamp.meta.json", $MetaFile)
if ($dl2.ExitCode -ne 0) { Write-Warning "meta json fetch failed: $($dl2.StdErr)" }

if (-not $KeepRemote) {
    Invoke-Ssh -Source "Remove-Item -LiteralPath (Join-Path `$env:TEMP 'lab\capture_$Stamp.etl'),(Join-Path `$env:TEMP 'lab\capture_$Stamp.pcapng') -Force -ErrorAction SilentlyContinue; Write-Output 'cleaned'" -LimitSec 30 | Out-Null
}

# ---------------------------------------------------------------- local verify
$info = Get-PcapngInfo -Path $OutFile
$localSha = (Get-FileHash -LiteralPath $OutFile -Algorithm SHA256).Hash.ToLower()
$meta = $null
if (Test-Path -LiteralPath $MetaFile) { $meta = [IO.File]::ReadAllText($MetaFile, [Text.Encoding]::UTF8) | ConvertFrom-Json }

$remoteSha = if ($meta -and $meta.pcap_sha256) { "$($meta.pcap_sha256)" } else { '' }
$shaOk = ($remoteSha -and $remoteSha -eq $localSha)

Write-Host ''
Write-Host "pcapng      : $OutFile"
Write-Host "bytes       : $($info.Bytes)"
Write-Host "packets     : $($info.Packets)"
Write-Host "tsresol     : $($info.TimestampResolutions -join ',')  (10^-n seconds; 6 = microseconds)"
Write-Host "sha256      : $localSha"
Write-Host "remote sha  : $remoteSha  match=$shaOk"
if ($meta) {
    Write-Host "capture     : $($meta.start) -> $($meta.stop) ($($meta.duration_ms) ms)"
    Write-Host "pktmon      : $($meta.pktmon_version)"
    Write-Host "prior fltrs : $($meta.preexisting_filters)"
}
if (-not $shaOk) { Write-Warning 'Remote/local sha256 mismatch - transfer may be truncated.' }

[pscustomobject]@{
    Target  = $Target
    OutFile = $OutFile
    Meta    = $MetaFile
    Bytes   = $info.Bytes
    Packets = $info.Packets
    Sha256  = $localSha
    ShaOk   = [bool]$shaOk
    Seconds = $Seconds
} | ConvertTo-Json -Depth 4 | Write-Output
