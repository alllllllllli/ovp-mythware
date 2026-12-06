$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$Root   = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run2\env'
$Art    = Join-Path $Root 'artifacts'
$Py     = 'C:\Users\admin\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
$Key    = "$env:USERPROFILE\.ssh\id_ed25519_mcloud"
$Peer   = '192.168.100.165'
$SelfIp = '192.168.100.157'
$RXPY   = Join-Path $Root 'rx_udp.py'
$RXPS   = Join-Path $Root 'rx_udp.ps1'
$Log    = Join-Path $Art 'exp_log.txt'
$R1     = 'ENVPROBE-TMP-python-udp'
$R2     = 'ENVPROBE-TMP-powershell-udp'
$Utf8   = New-Object Text.UTF8Encoding($false)

New-Item -ItemType Directory -Force -Path $Art | Out-Null
if (Test-Path $Log) { Remove-Item $Log -Force }
$script:SW = [Diagnostics.Stopwatch]::StartNew()

function Say([string]$m) {
    $line = "[{0,7:F2}s] {1}" -f $script:SW.Elapsed.TotalSeconds, $m
    [IO.File]::AppendAllText($Log, $line + "`r`n", $Utf8)
    Write-Host $line
}
function B64([string]$s) { [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($s)) }
function ProfileState {
    (Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' '
}
function RuleInventory {
    $n = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | ForEach-Object { $_.Name } | Sort-Object)
    $md5 = [BitConverter]::ToString(([Security.Cryptography.MD5]::Create()).ComputeHash([Text.Encoding]::UTF8.GetBytes(($n -join "`n")))).Replace('-','')
    "count=$($n.Count) md5=$md5"
}
function RuleNameCount([string]$dn) {
    return (@(Get-NetFirewallRule -DisplayName $dn -ErrorAction SilentlyContinue)).Count
}

function Send-Via {
    param([string]$RemoteB64, [int]$Limit = 60)
    $cli = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=no','-o','LogLevel=ERROR',
             '-o','ConnectTimeout=8','-i',$Key,"admin@$Peer",
             "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand $RemoteB64")
    $q = $cli | ForEach-Object { if ($_ -match '\s') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'ssh'; $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.Arguments = ($q -join ' ')
    $p = New-Object System.Diagnostics.Process; $p.StartInfo = $psi
    [void]$p.Start()
    $ot = $p.StandardOutput.ReadToEndAsync(); $et = $p.StandardError.ReadToEndAsync()
    $to = -not $p.WaitForExit($Limit * 1000)
    if ($to) { try { $p.Kill() } catch {} }
    return [pscustomobject]@{ Out = ([string]$ot.GetAwaiter().GetResult()).Trim(); Err = ([string]$et.GetAwaiter().GetResult()).Trim(); TimedOut = $to }
}

$UnicastB64 = B64 @'
$u = New-Object System.Net.Sockets.UdpClient
$dst = [System.Net.IPAddress]::Parse('192.168.100.157')
foreach ($i in 1..5) {
  $msg = 'MYTHWARE-ENV-PROBE-UNI-{0:D2}-SEQ' -f $i
  $b = [Text.Encoding]::ASCII.GetBytes($msg.PadRight(40,[char]'.'))
  [void]$u.Send($b, $b.Length, (New-Object System.Net.IPEndPoint($dst, 4705)))
  Start-Sleep -Milliseconds 180
}
$u.Close()
'SENT-UNICAST-5-FROM-165'
'@

$McastB64 = B64 @'
$ifIdx = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.100.*' }).InterfaceIndex
$u = New-Object System.Net.Sockets.UdpClient
$u.Client.SetSocketOption([System.Net.Sockets.SocketOptionLevel]::IP, [System.Net.Sockets.SocketOptionName]::MulticastInterface, ([BitConverter]::GetBytes([int]$ifIdx)))
$dst = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse('225.2.2.1'), 5512)
foreach ($i in 1..5) {
  $msg = 'MYTHWARE-ENV-PROBE-MC-{0:D2}-SEQ' -f $i
  $b = [Text.Encoding]::ASCII.GetBytes($msg.PadRight(40,[char]'.'))
  [void]$u.Send($b, $b.Length, $dst)
  Start-Sleep -Milliseconds 180
}
$u.Close()
"SENT-MCAST-5-FROM-165-if=$ifIdx"
'@

function Run-Rx {
    param([ValidateSet('py','ps')][string]$Kind, [int]$Port = 4705, [double]$Sec = 8.0,
          [string]$Tag, [string]$Mcast = '', [string]$McastIf = '')
    $out   = Join-Path $Art "rx_$Tag.jsonl"
    $ready = Join-Path $Art "ready_$Tag.json"
    Remove-Item $out,$ready -Force -ErrorAction SilentlyContinue

    if ($Kind -eq 'py') {
        $ar = @($RXPY,'--port',$Port,'--seconds',$Sec,'--out',$out,'--ready',$ready,'--label',"py-$Tag")
        if ($Mcast)   { $ar += @('--multicast',$Mcast) }
        if ($McastIf) { $ar += @('--ifip',$McastIf) }
        $proc = Start-Process -FilePath $Py -ArgumentList $ar -PassThru -WindowStyle Hidden
    } else {
        $ar = @('-NoProfile','-ExecutionPolicy','Bypass','-File',$RXPS,'-Port',$Port,'-Seconds',$Sec,
                '-Out',$out,'-Ready',$ready,'-Label',"ps-$Tag")
        if ($Mcast)   { $ar += @('-Multicast',$Mcast) }
        if ($McastIf) { $ar += @('-IfIp',$McastIf) }
        $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $ar -PassThru -WindowStyle Hidden
    }

    $waited = 0
    while (-not (Test-Path $ready) -and $waited -lt 8000) { Start-Sleep -Milliseconds 100; $waited += 100 }
    $rd = Test-Path $ready
    Say ("    rx[$Tag] kind=$Kind ready={0} after {1}ms pid={2}" -f $rd, $waited, $proc.Id)
    return [pscustomobject]@{ Proc = $proc; Out = $out; ReadyOk = $rd }
}

function Finish-Rx {
    param($Rx, [string]$Tag)
    $null = $Rx.Proc.WaitForExit(30000)
    Start-Sleep -Milliseconds 200
    $c = 0; $ln = @()
    if (Test-Path $Rx.Out) {
        $ln = @(Get-Content $Rx.Out -Encoding utf8)
        $end = $ln | Where-Object { $_ -match '"kind":\s*"rx-end"' } | Select-Object -Last 1
        if ($end) { $mm = [regex]::Match($end,'"count":\s*(\d+)'); if ($mm.Success) { $c = [int]$mm.Groups[1].Value } }
    }
    Say ("    RESULT[$Tag] received=$c")
    foreach ($l in $ln) { Say "        $l" }
    return $c
}

Say "=========== ENV INBOUND ROOT-CAUSE EXPERIMENT ==========="
Say "host=$env:COMPUTERNAME self=$SelfIp peer=$Peer"
$preProfiles = ProfileState
$preRules    = RuleInventory
Say "PRE  profiles: $preProfiles"
Say "PRE  rules:    $preRules"
Say ("PRE  leftover R1={0} R2={1} (expect 0/0)" -f (RuleNameCount $R1), (RuleNameCount $R2))

$results = [ordered]@{}
$windowSeconds = $null

try {
    Say ""
    Say "--- STEP A: firewall ON, NO allow rule, python rx 4705 ---"
    Say "    profiles=$(ProfileState)"
    $rx = Run-Rx -Kind py -Port 4705 -Sec 8 -Tag 'A_baseline_py_noRule'
    $s = Send-Via -RemoteB64 $UnicastB64
    Say ("    sender: timedOut={0} out={1} err={2}" -f $s.TimedOut, ($s.Out -replace "`r?`n",' | '), ($s.Err -replace "`r?`n",' | '))
    $results['A_python_no_rule'] = Finish-Rx -Rx $rx -Tag 'A'

    Say ""
    Say "--- STEP B1: add precise allow rule R1 (python.exe, UDP 4705+5512, remote 192.168.100.0/24) ---"
    try { Remove-NetFirewallRule -DisplayName $R1 -ErrorAction SilentlyContinue } catch {}
    New-NetFirewallRule -DisplayName $R1 -Direction Inbound -Action Allow -Protocol UDP `
        -LocalPort 4705,5512 -Program $Py -RemoteAddress 192.168.100.0/24 -Profile Any -Enabled True `
        -Description 'temporary env root-cause probe; removed by script' | Out-Null
    $chk = Get-NetFirewallRule -DisplayName $R1 -ErrorAction SilentlyContinue
    $pf  = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $chk
    $af  = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $chk
    $ap  = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $chk
    Say ("    R1 created: enabled={0} action={1} profile={2}" -f $chk.Enabled, $chk.Action, $chk.Profile)
    Say ("    R1 filters: proto={0} lport={1} raddr={2}" -f $pf.Protocol, $pf.LocalPort, $af.RemoteAddress)
    Say ("    R1 program: {0}" -f $ap.Program)
    Say "    profiles=$(ProfileState)"

    $rx = Run-Rx -Kind py -Port 4705 -Sec 8 -Tag 'B1_py_withRule'
    $s = Send-Via -RemoteB64 $UnicastB64
    Say ("    sender: timedOut={0} out={1} err={2}" -f $s.TimedOut, ($s.Out -replace "`r?`n",' | '), ($s.Err -replace "`r?`n",' | '))
    $results['B1_python_with_allow_rule'] = Finish-Rx -Rx $rx -Tag 'B1'

    Say ""
    Say "--- STEP B2: same rule, python rx on 225.2.2.1:5512 (multicast) ---"
    $rx = Run-Rx -Kind py -Port 5512 -Sec 8 -Tag 'B2_py_mcast' -Mcast '225.2.2.1' -McastIf $SelfIp
    $s = Send-Via -RemoteB64 $McastB64
    Say ("    sender: timedOut={0} out={1} err={2}" -f $s.TimedOut, ($s.Out -replace "`r?`n",' | '), ($s.Err -replace "`r?`n",' | '))
    $results['B2_python_mcast_with_allow_rule'] = Finish-Rx -Rx $rx -Tag 'B2'

    Say ""
    Say "--- STEP C: allow rule R2 for powershell.exe UDP, rx = powershell.exe ---"
    try { Remove-NetFirewallRule -DisplayName $R2 -ErrorAction SilentlyContinue } catch {}
    $psExe = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    New-NetFirewallRule -DisplayName $R2 -Direction Inbound -Action Allow -Protocol UDP `
        -LocalPort 4705,5512 -Program $psExe -RemoteAddress 192.168.100.0/24 -Profile Any -Enabled True `
        -Description 'temporary env root-cause probe; removed by script' | Out-Null
    Say ("    R2 created: found={0}" -f [bool](Get-NetFirewallRule -DisplayName $R2 -ErrorAction SilentlyContinue))
    $rx = Run-Rx -Kind ps -Port 4705 -Sec 8 -Tag 'C_ps_withRule'
    $s = Send-Via -RemoteB64 $UnicastB64
    Say ("    sender: timedOut={0} out={1} err={2}" -f $s.TimedOut, ($s.Out -replace "`r?`n",' | '), ($s.Err -replace "`r?`n",' | '))
    $results['C_powershell_with_allow_rule'] = Finish-Rx -Rx $rx -Tag 'C'

    Say ""
    Say "--- STEP D: WINDOW - disable Public profile ONLY, rx = powershell.exe ---"
    $w0 = Get-Date
    $wsw = [Diagnostics.Stopwatch]::StartNew()
    Set-NetFirewallProfile -Profile Public -Enabled False
    Say "    window opened: profiles=$(ProfileState)"
    $rx = Run-Rx -Kind ps -Port 4705 -Sec 8 -Tag 'D_ps_window'
    $s = Send-Via -RemoteB64 $UnicastB64
    Say ("    sender: timedOut={0} out={1} err={2}" -f $s.TimedOut, ($s.Out -replace "`r?`n",' | '), ($s.Err -replace "`r?`n",' | '))
    $results['D_powershell_window'] = Finish-Rx -Rx $rx -Tag 'D'
    Set-NetFirewallProfile -Profile Public -Enabled True
    $wsw.Stop(); $w1 = Get-Date
    $windowSeconds = [math]::Round($wsw.Elapsed.TotalSeconds, 2)
    Say ("    window CLOSED duration={0}s ({1} -> {2})" -f $windowSeconds, $w0.ToString('HH:mm:ss.fff'), $w1.ToString('HH:mm:ss.fff'))
    Say "    profiles=$(ProfileState)"

    Say ""
    Say "--- STEP E: remove R1+R2, python rx again ---"
    Remove-NetFirewallRule -DisplayName $R1 -ErrorAction SilentlyContinue
    Remove-NetFirewallRule -DisplayName $R2 -ErrorAction SilentlyContinue
    Say ("    after removal R1={0} R2={1}" -f (RuleNameCount $R1), (RuleNameCount $R2))
    $rx = Run-Rx -Kind py -Port 4705 -Sec 8 -Tag 'E_py_afterCleanup'
    $s = Send-Via -RemoteB64 $UnicastB64
    Say ("    sender: timedOut={0} out={1} err={2}" -f $s.TimedOut, ($s.Out -replace "`r?`n",' | '), ($s.Err -replace "`r?`n",' | '))
    $results['E_python_after_cleanup'] = Finish-Rx -Rx $rx -Tag 'E'
}
catch {
    Say "EXCEPTION: $($_.Exception.Message)"
    Say $_.ScriptStackTrace
}
finally {
    Say ""
    Say "--- FINALLY: unconditional restore ---"
    try { Remove-NetFirewallRule -DisplayName $R1 -ErrorAction SilentlyContinue } catch {}
    try { Remove-NetFirewallRule -DisplayName $R2 -ErrorAction SilentlyContinue } catch {}
    try { Set-NetFirewallProfile -All -Enabled True } catch {}
    Say "POST profiles: $(ProfileState)"
    Say "POST rules:    $(RuleInventory)"
    Say "PRE  profiles: $preProfiles"
    Say "PRE  rules:    $preRules"
    Say ("POST leftover R1={0} R2={1} (expect 0/0)" -f (RuleNameCount $R1), (RuleNameCount $R2))
    Say ""
    Say "=========== SUMMARY ==========="
    foreach ($k in @($results.Keys)) { Say ("  {0,-38} = {1}" -f $k, $results[$k]) }
    Say ("  window_seconds = {0}" -f $windowSeconds)
    $script:SW.Stop()
    Say ("  total_elapsed = {0:F1}s" -f $script:SW.Elapsed.TotalSeconds)
}
