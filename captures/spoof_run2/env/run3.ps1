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
$Log    = Join-Path $Art 'run3_log.txt'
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
function ProfileState { (Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' ' }
function PortOwner([int]$p) {
    $e = @(Get-NetUDPEndpoint -LocalPort $p -ErrorAction SilentlyContinue)
    if ($e.Count -eq 0) { return 'FREE' }
    return (($e | ForEach-Object { $pn = try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { '?' }; "$($_.LocalAddress):$($_.LocalPort) pid=$($_.OwningProcess) $pn" }) -join ' ; ')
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
$u.Close(); 'SENT-UNICAST-5-FROM-165'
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
$u.Close(); "SENT-MCAST-5-FROM-165-if=$ifIdx"
'@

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
    return ([string]$ot.GetAwaiter().GetResult()).Trim()
}

function RunRx {
    param([ValidateSet('py','ps')][string]$Kind, [int]$Port, [double]$Sec, [string]$Tag,
          [string]$Mcast = '', [string]$McastIf = '')
    $out = Join-Path $Art "rx_$Tag.jsonl"; $ready = Join-Path $Art "ready_$Tag.json"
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
    $w = 0; while (-not (Test-Path $ready) -and $w -lt 6000) { Start-Sleep -Milliseconds 100; $w += 100 }
    Say ("    rx[$Tag] $Kind ready={0} after {1}ms pid={2}" -f (Test-Path $ready), $w, $proc.Id)
    return [pscustomobject]@{ Proc = $proc; Out = $out; ReadyOk = (Test-Path $ready) }
}
function FinishRx {
    param($Rx, [string]$Tag)
    $null = $Rx.Proc.WaitForExit(30000); Start-Sleep -Milliseconds 200
    $c = -1; $ln = @()
    if (Test-Path $Rx.Out) {
        $ln = @(Get-Content $Rx.Out -Encoding utf8)
        $end = $ln | Where-Object { $_ -match '"kind":\s*"rx-end"' } | Select-Object -Last 1
        if ($end) { $m = [regex]::Match($end,'"count":\s*(\d+)'); if ($m.Success) { $c = [int]$m.Groups[1].Value } }
    }
    Say ("    RESULT[$Tag] received=$c")
    foreach ($l in $ln) { Say "        $l" }
    return $c
}

Say "=========== RUN3: CORRECTED RECEIVERS ==========="
Say "PRE profiles: $(ProfileState)"
$res = [ordered]@{}

Say ""
Say "--- STEP 1: python rx 4705, firewall ON, NO allow rule ---"
Say "    4705 before: $(PortOwner 4705)"
$rx = RunRx -Kind py -Port 4705 -Sec 8 -Tag 'R3_1_py_noRule'
Say "    4705 during: $(PortOwner 4705)"
Say "    sender: $(Send-Via -RemoteB64 $UnicastB64)"
$res['1_python_no_rule'] = FinishRx -Rx $rx -Tag 'R3_1'

Say ""
Say "--- STEP 2: powershell rx 4705 (FIXED), firewall ON, NO allow rule ---"
Say "    4705 before: $(PortOwner 4705)"
$rx = RunRx -Kind ps -Port 4705 -Sec 8 -Tag 'R3_2_ps_noRule'
Say "    4705 during: $(PortOwner 4705)"
Say "    sender: $(Send-Via -RemoteB64 $UnicastB64)"
$res['2_powershell_no_rule'] = FinishRx -Rx $rx -Tag 'R3_2'

Say ""
Say "--- STEP 3: powershell rx 5512 + join 225.2.2.1, firewall ON, NO allow rule ---"
Say "    5512 before: $(PortOwner 5512)"
$rx = RunRx -Kind ps -Port 5512 -Sec 9 -Tag 'R3_3_ps_mcast' -Mcast '225.2.2.1' -McastIf $SelfIp
Say "    5512 during: $(PortOwner 5512)"
Say "    sender: $(Send-Via -RemoteB64 $McastB64)"
$res['3_powershell_mcast_no_rule'] = FinishRx -Rx $rx -Tag 'R3_3'

Say ""
Say "--- STEP 4: WINDOW - all profiles disabled 10s, powershell rx 4705 ---"
$wsw = [Diagnostics.Stopwatch]::StartNew(); $w0 = Get-Date
Set-NetFirewallProfile -All -Enabled False
Say "    window open  profiles=$(ProfileState)  at=$($w0.ToString('HH:mm:ss.fff'))"
$rx = RunRx -Kind ps -Port 4705 -Sec 8 -Tag 'R3_4_ps_window'
Say "    sender: $(Send-Via -RemoteB64 $UnicastB64)"
$res['4_powershell_window'] = FinishRx -Rx $rx -Tag 'R3_4'
Set-NetFirewallProfile -All -Enabled True
$wsw.Stop(); $w1 = Get-Date
Say ("    window CLOSED duration={0}s ({1} -> {2})" -f [math]::Round($wsw.Elapsed.TotalSeconds,2), $w0.ToString('HH:mm:ss.fff'), $w1.ToString('HH:mm:ss.fff'))
Say "    profiles=$(ProfileState)"
$res['window_seconds'] = [math]::Round($wsw.Elapsed.TotalSeconds,2)

Say ""
Say "--- STEP 5: after window, powershell rx 4705 again (firewall ON again) ---"
$rx = RunRx -Kind ps -Port 4705 -Sec 8 -Tag 'R3_5_ps_after'
Say "    sender: $(Send-Via -RemoteB64 $UnicastB64)"
$res['5_powershell_after_window'] = FinishRx -Rx $rx -Tag 'R3_5'

Say ""
Say "--- FINAL ---"
Say "profiles=$(ProfileState)"
Say ("leftover ENVPROBE rules={0}" -f (@(Get-NetFirewallRule -DisplayName 'ENVPROBE-TMP-*' -ErrorAction SilentlyContinue)).Count)
Say ("4705 now: " + (PortOwner 4705))
Say ""
Say "=========== SUMMARY ==========="
foreach ($k in @($res.Keys)) { Say ("  {0,-34} = {1}" -f $k, $res[$k]) }
$script:SW.Stop(); Say ("total={0:F1}s" -f $script:SW.Elapsed.TotalSeconds)
