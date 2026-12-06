$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$Root   = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run2\env'
$Art    = Join-Path $Root 'artifacts'
$Py     = 'C:\Users\admin\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
$Key    = "$env:USERPROFILE\.ssh\id_ed25519_mcloud"
$Peer   = '192.168.100.165'
$RXPY   = Join-Path $Root 'rx_udp.py'
$RXPS   = Join-Path $Root 'rx_udp.ps1'
$Log    = Join-Path $Art 'run4_log.txt'
$Utf8   = New-Object Text.UTF8Encoding($false)
New-Item -ItemType Directory -Force -Path $Art | Out-Null
if (Test-Path $Log) { Remove-Item $Log -Force }
$script:SW = [Diagnostics.Stopwatch]::StartNew()

function Say([string]$m) {
    $line = "[{0,7:F2}s] {1}" -f $script:SW.Elapsed.TotalSeconds, $m
    [IO.File]::AppendAllText($Log, $line + "`r`n", $Utf8); Write-Host $line
}
function B64([string]$s) { [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($s)) }
function ProfileState { (Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' ' }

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
    param([ValidateSet('py','ps')][string]$Kind, [int]$Port, [double]$Sec, [string]$Tag)
    $out = Join-Path $Art "rx_$Tag.jsonl"; $ready = Join-Path $Art "ready_$Tag.json"
    Remove-Item $out,$ready -Force -ErrorAction SilentlyContinue
    if ($Kind -eq 'py') {
        $ar = @($RXPY,'--port',$Port,'--seconds',$Sec,'--out',$out,'--ready',$ready,'--label',"py-$Tag")
        $proc = Start-Process -FilePath $Py -ArgumentList $ar -PassThru -WindowStyle Hidden
    } else {
        $ar = @('-NoProfile','-ExecutionPolicy','Bypass','-File',$RXPS,'-Port',$Port,'-Seconds',$Sec,
                '-Out',$out,'-Ready',$ready,'-Label',"ps-$Tag")
        $proc = Start-Process -FilePath powershell.exe -ArgumentList $ar -PassThru -WindowStyle Hidden
    }
    $w = 0; while (-not (Test-Path $ready) -and $w -lt 6000) { Start-Sleep -Milliseconds 100; $w += 100 }
    Say ("    rx[$Tag] $Kind ready={0} pid={1}" -f (Test-Path $ready), $proc.Id)
    return [pscustomobject]@{ Proc = $proc; Out = $out }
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

Say "=========== RUN4: MINIMAL WINDOW = disable only the powershell BLOCK rules ==========="
Say "PRE profiles: $(ProfileState)"

$psBlocks = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue |
    Where-Object { (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue).Program -match '(?i)powershell' })
Say "powershell inbound block rules: $($psBlocks.Count)"
$names = @($psBlocks | ForEach-Object { $_.Name })
foreach ($r in $psBlocks) {
    $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r
    Say ("    Name={0}" -f $r.Name)
    Say ("      proto={0} prof={1} display={2}" -f $pf.Protocol, $r.Profile, $r.DisplayName)
}

$res = [ordered]@{}
$win = $null
try {
    Say ""
    Say "--- STEP 1: all profiles ON, disable ONLY those block rules, powershell rx 4705 ---"
    $wsw = [Diagnostics.Stopwatch]::StartNew(); $w0 = Get-Date
    foreach ($n in $names) { Set-NetFirewallRule -Name $n -Enabled False }
    Say ("    window opened at {0}; profiles={1}" -f $w0.ToString('HH:mm:ss.fff'), (ProfileState))
    Say ("    block rules now Enabled: {0}" -f ((@($names | ForEach-Object { (Get-NetFirewallRule -Name $_).Enabled })) -join ','))
    $rx = RunRx -Kind ps -Port 4705 -Sec 8 -Tag 'R4_1_ps_blockoff'
    Say "    sender: $(Send-Via -RemoteB64 $UnicastB64)"
    $res['1_powershell_block_rules_off'] = FinishRx -Rx $rx -Tag 'R4_1'
    foreach ($n in $names) { Set-NetFirewallRule -Name $n -Enabled True }
    $wsw.Stop(); $w1 = Get-Date
    $win = [math]::Round($wsw.Elapsed.TotalSeconds,2)
    Say ("    window CLOSED at {0}; duration={1}s" -f $w1.ToString('HH:mm:ss.fff'), $win)
    Say ("    block rules restored Enabled: {0}" -f ((@($names | ForEach-Object { (Get-NetFirewallRule -Name $_).Enabled })) -join ','))

    Say ""
    Say "--- STEP 2: control - python rx 4705, all rules untouched, firewall ON ---"
    $rx = RunRx -Kind py -Port 4705 -Sec 8 -Tag 'R4_2_py_control'
    Say "    sender: $(Send-Via -RemoteB64 $UnicastB64)"
    $res['2_python_control'] = FinishRx -Rx $rx -Tag 'R4_2'

    Say ""
    Say "--- STEP 3: re-confirm powershell rx with block rules back ON ---"
    $rx = RunRx -Kind ps -Port 4705 -Sec 8 -Tag 'R4_3_ps_restored'
    Say "    sender: $(Send-Via -RemoteB64 $UnicastB64)"
    $res['3_powershell_after_restore'] = FinishRx -Rx $rx -Tag 'R4_3'
}
finally {
    Say ""
    Say "--- FINALLY ---"
    foreach ($n in $names) { try { Set-NetFirewallRule -Name $n -Enabled True } catch {} }
    Say ("block rules Enabled: {0} (want True,True)" -f ((@($names | ForEach-Object { (Get-NetFirewallRule -Name $_).Enabled })) -join ','))
    Say "profiles=$(ProfileState)"
    Say ("leftover ENVPROBE rules={0}" -f (@(Get-NetFirewallRule -DisplayName 'ENVPROBE-TMP-*' -ErrorAction SilentlyContinue)).Count)
}
Say ""
Say "=========== SUMMARY ==========="
foreach ($k in @($res.Keys)) { Say ("  {0,-36} = {1}" -f $k, $res[$k]) }
Say ("  window_seconds = {0}" -f $win)
$script:SW.Stop(); Say ("total={0:F1}s" -f $script:SW.Elapsed.TotalSeconds)
