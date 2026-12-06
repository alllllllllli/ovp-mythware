#Requires -Version 5.1
<#
.SYNOPSIS
    Post-experiment rollback and verification for a Mythware lab host.

.DESCRIPTION
    Brings the host back to its pre-experiment state and proves it, item by item:
        1. kill leftover runner processes whose command line contains -Marker
        2. delete the remote staging directory %TEMP%\lab
        3. StudentMain still running and Responding, still owning 4705/5512/4809
        4. the client is still pointed at -ExpectedTeacher (recovered from MESS +0x0C)
        5. no scheduled task belonging to this experiment exists
        6. no new IP alias on the lab adapter (exactly one 192.168.100.x, no stray IPv4)

    Prints PASS/FAIL per item and a final ROLLBACK_RESULT line. Exit code 0 = all PASS.

    Never touches TeacherMain / StudentMain: only powershell.exe / pwsh.exe processes that
    match -Marker are terminated.

.PARAMETER Target
    Remote IPv4 address.

.PARAMETER Marker
    Substring that identifies this experiment's runner processes. Default discovery_spoof.

.PARAMETER ExpectedTeacher
    Teacher IP the client should still be attached to. Default 192.168.100.108

.PARAMETER Seconds
    Capture window used for check 4. Default 6.

.EXAMPLE
    .\lab_rollback.ps1 -Target 192.168.100.165

.NOTES
    Part of the Mythware lab harness.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string]$Target,
    [string]$Marker = 'discovery_spoof',
    [string]$ExpectedTeacher = '192.168.100.108',
    [int]$Seconds = 6,
    [string]$SshKey = "$env:USERPROFILE\.ssh\id_ed25519_mcloud",
    [string]$SshUser = 'admin',
    [switch]$SkipProcessKill
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$SshOpts = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=10', '-i', $SshKey)
$SshBase = "C:/Users/$SshUser/AppData/Local/Temp"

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
    param([string[]]$ScpArgs, [int]$LimitSec = 180)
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

# -------- compact pcapng reader (MESS +0x0C only) --------
function Get-MessTeacherIp {
    param([string]$Path)
    $b = [IO.File]::ReadAllBytes($Path)
    $n = $b.Length
    $off = 0
    $hits = @{}
    while ($off + 12 -le $n) {
        $btype = [BitConverter]::ToUInt32($b, $off)
        $blen = [BitConverter]::ToUInt32($b, $off + 4)
        if ($blen -lt 12 -or ($off + $blen) -gt $n) { break }
        if ($btype -eq 6) {
            $capLen = [BitConverter]::ToInt32($b, $off + 20)
            if ($capLen -gt 42 -and ($off + 28 + $capLen) -le $n) {
                $o = $off + 28
                $et = ([int]$b[$o + 12] -shl 8) -bor [int]$b[$o + 13]
                $ip = $o + 14
                if ($et -eq 0x0800) {
                    $ihl = ([int]$b[$ip] -band 0x0f) * 4
                    if ([int]$b[$ip + 9] -eq 17) {
                        $u = $ip + $ihl
                        if (($u + 8 + 16) -le ($o + $capLen)) {
                            $dport = ([int]$b[$u + 2] -shl 8) -bor [int]$b[$u + 3]
                            if ($dport -eq 5512) {
                                $tag = [Text.Encoding]::ASCII.GetString($b, $u + 8, 4)
                                if ($tag -eq 'MESS') {
                                    $t = '{0}.{1}.{2}.{3}' -f $b[$u + 20], $b[$u + 21], $b[$u + 22], $b[$u + 23]
                                    if ($hits.ContainsKey($t)) { $hits[$t]++ } else { $hits[$t] = 1 }
                                }
                            }
                        }
                    }
                }
            }
        }
        $off += $blen
    }
    if ($hits.Count -eq 0) { return $null }
    return ($hits.GetEnumerator() | Sort-Object -Property Value -Descending | Select-Object -First 1).Key
}

# ---------------------------------------------------------------- collect
$results = New-Object System.Collections.ArrayList
function Add-Result([string]$Name, [bool]$Pass, [string]$Detail) {
    [void]$results.Add([pscustomobject]@{ Check = $Name; Pass = $Pass; Detail = $Detail })
    $tag = if ($Pass) { 'PASS' } else { 'FAIL' }
    Write-Host ("[{0}] {1}: {2}" -f $tag, $Name, $Detail)
}

Write-Host "=== lab_rollback target=$Target marker=$Marker expected_teacher=$ExpectedTeacher ==="

# ---- 1. process cleanup
$killSrc = @"
`$me = `$PID
`$hits = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object { `$_.ProcessId -ne `$me -and `$_.CommandLine -and `$_.CommandLine -like '*$Marker*' -and (`$_.Name -eq 'powershell.exe' -or `$_.Name -eq 'pwsh.exe') })
`$killed = @()
foreach (`$h in `$hits) {
    if ('$($SkipProcessKill.IsPresent)' -eq 'True') { continue }
    try { Stop-Process -Id `$h.ProcessId -Force -ErrorAction Stop; `$killed += `$h.ProcessId } catch { }
}
Start-Sleep -Milliseconds 600
`$left = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object { `$_.ProcessId -ne `$me -and `$_.CommandLine -and `$_.CommandLine -like '*$Marker*' -and (`$_.Name -eq 'powershell.exe' -or `$_.Name -eq 'pwsh.exe') })
Write-Output ('MATCHED=' + `$hits.Count)
Write-Output ('KILLED=' + ((`$killed -join ',')))
Write-Output ('LEFT=' + `$left.Count)
foreach (`$l in `$left) { Write-Output ('LEFT_PID=' + `$l.ProcessId + ' ' + `$l.Name) }
"@
$r1 = Invoke-Ssh -Source $killSrc -LimitSec 120
$matched = if ($r1.StdOut -match 'MATCHED=(\d+)') { [int]$Matches[1] } else { -1 }
$leftCnt = if ($r1.StdOut -match 'LEFT=(\d+)') { [int]$Matches[1] } else { -1 }
$leftPids = @($r1.StdOut -split "`r?`n" | Where-Object { $_ -match '^LEFT_PID=' })
Add-Result 'leftover-runner-processes' ($leftCnt -eq 0) $(if ($leftCnt -lt 0) { "probe failed: $($r1.StdErr)" } else { "matched=$matched left=$leftCnt $($leftPids -join ' ')" })

# ---- 2. staging dir removal
$r2 = Invoke-Ssh -Source @"
`$lab = Join-Path `$env:TEMP 'lab'
if (Test-Path -LiteralPath `$lab) { Remove-Item -LiteralPath `$lab -Recurse -Force -ErrorAction SilentlyContinue }
`$still = Test-Path -LiteralPath `$lab
Write-Output ('LABDIR_EXISTS=' + `$still)
"@ -LimitSec 60
$labExists = ($r2.StdOut -match 'LABDIR_EXISTS=True')
Add-Result 'staging-dir-removed' (-not $labExists) $(if ($r2.StdOut -match 'LABDIR_EXISTS=') { "temp\lab exists=$labExists" } else { "probe failed: $($r2.StdErr)" })

# ---- 3. StudentMain health + UDP ownership
$r3 = Invoke-Ssh -Source @'
$ErrorActionPreference = 'Continue'
$procs = @(Get-Process -Name StudentMain -ErrorAction SilentlyContinue)
if ($procs.Count -eq 0) { Write-Output 'STUDENT=none' } else {
    foreach ($p in $procs) { Write-Output ("STUDENT=pid:{0} responding:{1} start:{2}" -f $p.Id, $p.Responding, $p.StartTime.ToString('o')) }
    foreach ($port in 4705, 5512, 4809) {
        $owner = @(Get-NetUDPEndpoint -LocalPort $port -ErrorAction SilentlyContinue | ForEach-Object { $_.OwningProcess })
        Write-Output ("ENDPOINT={0} owners:{1}" -f $port, ($owner -join ','))
    }
}
'@ -LimitSec 90
$studentOk = $false
$detail3 = @()
foreach ($line in ($r3.StdOut -split "`r?`n" | Where-Object { $_.Trim() })) {
    if ($line -match '^STUDENT=pid:(\d+) responding:(\w+) start:(\S+)') {
        $detail3 += "pid=$($Matches[1]) responding=$($Matches[2])"
        if ($Matches[2] -eq 'True') { $studentOk = $true }
    } elseif ($line -match '^ENDPOINT=(\d+) owners:(.*)$') {
        $detail3 += "$($Matches[1])<-$($Matches[2])"
    } elseif ($line -eq 'STUDENT=none') { $detail3 += 'StudentMain missing' }
}
$eps = @($r3.StdOut -split "`r?`n" | Where-Object { $_ -match '^ENDPOINT=' })
$epsOwned = ($eps.Count -ge 3 -and -not ($eps -match 'owners:\s*$'))
Add-Result 'studentmain-alive' ($studentOk -and $epsOwned) (($detail3 -join ' '))

# ---- 4. still attached to expected teacher
$stamp = (Get-Date).ToString('yyyyMMddHHmmss')
$r4 = Invoke-Ssh -Source @"
`$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
`$dir = Join-Path `$env:TEMP 'lab_rb'
New-Item -ItemType Directory -Force -Path `$dir | Out-Null
`$etl  = Join-Path `$dir 'rb_$stamp.etl'
`$pcap = Join-Path `$dir 'rb_$stamp.pcapng'
Remove-Item `$etl,`$pcap -Force -ErrorAction SilentlyContinue
`$status = (& pktmon status 2>&1 | Out-String)
& pktmon filter remove 2>&1 | Out-Null
& pktmon filter add lab_rb -t UDP -p 5512 2>&1 | Out-Null
`$startOut = (& pktmon start --capture --pkt-size 0 -f `$etl 2>&1 | Out-String)
if (`$LASTEXITCODE -ne 0) { & pktmon filter remove 2>&1 | Out-Null; Write-Output ('START_FAILED ' + (`$startOut -replace '\s+', ' ')); exit 0 }
Start-Sleep -Seconds $Seconds
& pktmon stop 2>&1 | Out-Null
& pktmon filter remove 2>&1 | Out-Null
& pktmon etl2pcap `$etl --out `$pcap 2>&1 | Out-Null
if (Test-Path `$pcap) { Write-Output 'PCAP_OK' } else { Write-Output 'NO_PCAP' }
"@ -LimitSec ($Seconds + 120)

$teacherSeen = $null
if ($r4.StdOut -match 'PCAP_OK') {
    $tmp = Join-Path $env:TEMP ("lab_rb_$stamp.pcapng")
    $dl = Invoke-Scp -ScpArgs @('-O', "${SshUser}@${Target}:/Users/$SshUser/AppData/Local/Temp/lab_rb/rb_$stamp.pcapng", $tmp)
    if ($dl.ExitCode -eq 0 -and (Test-Path -LiteralPath $tmp)) {
        $teacherSeen = Get-MessTeacherIp -Path $tmp
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
}
Invoke-Ssh -Source "Remove-Item -LiteralPath (Join-Path `$env:TEMP 'lab_rb') -Recurse -Force -ErrorAction SilentlyContinue; Write-Output 'cleaned'" -LimitSec 60 | Out-Null

if ($r4.StdOut -match 'START_FAILED') {
    Add-Result 'attached-to-expected-teacher' $false "pktmon start failed: $($r4.StdOut -match 'START_FAILED')"
} elseif ($teacherSeen) {
    Add-Result 'attached-to-expected-teacher' ($teacherSeen -eq $ExpectedTeacher) "seen=$teacherSeen expected=$ExpectedTeacher"
} else {
    Add-Result 'attached-to-expected-teacher' $false "no MESS observed in ${Seconds}s (start=$($r4.StdOut -match 'START_FAILED'))"
}

# ---- 5. scheduled tasks
$r5 = Invoke-Ssh -Source @'
$ErrorActionPreference = 'SilentlyContinue'
# Only non-Microsoft tasks whose name looks like this experiment's. The pattern is
# anchored on purpose: a bare 'lab' substring matches built-in names such as
# '*Avai*lable'.
$pat = '^(lab[_-]|spoof|discovery[_-]?spoof|mythwarelab|lab$|lab_)'
$bad = @(Get-ScheduledTask | Where-Object {
        $_.TaskPath -notlike '\Microsoft\*' -and $_.TaskName -match $pat
    })
Write-Output ('TASKCOUNT=' + $bad.Count)
foreach ($t in $bad) { Write-Output ('TASK=' + $t.TaskPath + $t.TaskName) }
$total = @(Get-ScheduledTask).Count
Write-Output ('TASKTOTAL=' + $total)
'@ -LimitSec 180
$taskCnt = if ($r5.StdOut -match 'TASKCOUNT=(\d+)') { [int]$Matches[1] } else { -1 }
$taskLines = @($r5.StdOut -split "`r?`n" | Where-Object { $_ -match '^TASK=' })
$taskTotal = if ($r5.StdOut -match 'TASKTOTAL=(\d+)') { [int]$Matches[1] } else { -1 }
Add-Result 'no-experiment-scheduled-task' ($taskCnt -eq 0) $(if ($taskCnt -lt 0) { "probe failed: $($r5.StdErr)" } else { "suspicious=$taskCnt total_tasks=$taskTotal $($taskLines -join ' ')" })

# ---- 6. IP aliases
$r6 = Invoke-Ssh -Source @'
$ErrorActionPreference = 'SilentlyContinue'
$all = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' })
foreach ($a in $all) { Write-Output ("ADDR={0}/{1} if={2}" -f $a.IPAddress, $a.PrefixLength, $a.InterfaceIndex) }
$lan = @($all | Where-Object { $_.IPAddress -like '192.168.100.*' })
Write-Output ('LANCOUNT=' + $lan.Count)
'@ -LimitSec 90
$addrs = @($r6.StdOut -split "`r?`n" | Where-Object { $_ -match '^ADDR=' })
$lanCnt = if ($r6.StdOut -match 'LANCOUNT=(\d+)') { [int]$Matches[1] } else { -1 }
$strayCount = @($addrs | Where-Object { $_ -notmatch '192\.168\.100\.\d+' -and $_ -notmatch '172\.24\.\d+\.\d+' }).Count
Add-Result 'no-new-ip-alias' (($lanCnt -eq 1) -and ($strayCount -eq 0)) "lan_192.168.100_count=$lanCnt stray_ipv4=$strayCount :: $($addrs -join ' | ')"

# ---------------------------------------------------------------- summary
$pass = @($results | Where-Object { $_.Pass }).Count
$total2 = $results.Count
Write-Host ''
Write-Host ("ROLLBACK_RESULT: " + $(if ($pass -eq $total2) { 'PASS' } else { 'FAIL' }) + " ($pass/$total2)")
Write-Host ("target=$Target marker=$Marker expected_teacher=$ExpectedTeacher at=" + (Get-Date).ToString('o'))

$json = [ordered]@{
    target   = $Target
    marker   = $Marker
    expected = $ExpectedTeacher
    when     = (Get-Date).ToString('o')
    pass     = ($pass -eq $total2)
    checks   = @($results)
} | ConvertTo-Json -Depth 5 -Compress
$outDir = Join-Path (Join-Path $PSScriptRoot 'out') $Target
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
[IO.File]::WriteAllText((Join-Path $outDir ("rollback_{0}.json" -f (Get-Date).ToString('yyyyMMdd-HHmmss'))), $json, $Utf8NoBom)

if ($pass -ne $total2) { exit 1 } else { exit 0 }
