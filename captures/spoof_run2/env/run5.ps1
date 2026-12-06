$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$Root = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run2\env'
$Art  = Join-Path $Root 'artifacts'
$Py   = 'C:\Users\admin\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
$Key  = "$env:USERPROFILE\.ssh\id_ed25519_mcloud"
$Peer = '192.168.100.165'
$RXPY = Join-Path $Root 'rx_udp.py'
$RXPS = Join-Path $Root 'rx_udp.ps1'
$Log  = Join-Path $Art 'run5_log.txt'
$Utf8 = New-Object Text.UTF8Encoding($false)
$Port = 4707
$R2   = 'ENVPROBE-TMP-powershell-udp'
New-Item -ItemType Directory -Force -Path $Art | Out-Null
if (Test-Path $Log) { Remove-Item $Log -Force }
$script:SW = [Diagnostics.Stopwatch]::StartNew()

function Say([string]$m) {
    $line = "[{0,7:F2}s] {1}" -f $script:SW.Elapsed.TotalSeconds, $m
    [IO.File]::AppendAllText($Log, $line + "`r`n", $Utf8); Write-Host $line
}
function B64([string]$s) { [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($s)) }
function ProfileState { (Get-NetFirewallProfile | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join ' ' }
function PortOwner([int]$p) {
    $e = @(Get-NetUDPEndpoint -LocalPort $p -ErrorAction SilentlyContinue)
    if ($e.Count -eq 0) { return 'FREE' }
    return (($e | ForEach-Object { $pn = try { (Get-Process -Id $_.OwningProcess -ErrorAction Stop).ProcessName } catch { '?' }; "pid=$($_.OwningProcess) $pn" }) -join ' ; ')
}

$Sender = B64 @'
param($port)
$u = New-Object System.Net.Sockets.UdpClient
$dst = [System.Net.IPAddress]::Parse('192.168.100.157')
foreach ($i in 1..5) {
  $msg = 'MYTHWARE-ENV-PROBE-UNI-{0:D2}-SEQ' -f $i
  $b = [Text.Encoding]::ASCII.GetBytes($msg.PadRight(40,[char]'.'))
  [void]$u.Send($b, $b.Length, (New-Object System.Net.IPEndPoint($dst, 4707)))
  Start-Sleep -Milliseconds 180
}
$u.Close(); 'SENT-UNICAST-5-TO-4707'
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
    param([ValidateSet('py','ps')][string]$Kind, [int]$P, [double]$Sec, [string]$Tag)
    $out = Join-Path $Art "rx_$Tag.jsonl"; $ready = Join-Path $Art "ready_$Tag.json"
    Remove-Item $out,$ready -Force -ErrorAction SilentlyContinue
    if ($Kind -eq 'py') {
        $ar = @($RXPY,'--port',$P,'--seconds',$Sec,'--out',$out,'--ready',$ready,'--label',"py-$Tag")
        $proc = Start-Process -FilePath $Py -ArgumentList $ar -PassThru -WindowStyle Hidden
    } else {
        $ar = @('-NoProfile','-ExecutionPolicy','Bypass','-File',$RXPS,'-Port',$P,'-Seconds',$Sec,
                '-Out',$out,'-Ready',$ready,'-Label',"ps-$Tag")
        $proc = Start-Process -FilePath powershell.exe -ArgumentList $ar -PassThru -WindowStyle Hidden
    }
    $w = 0; while (-not (Test-Path $ready) -and $w -lt 6000) { Start-Sleep -Milliseconds 100; $w += 100 }
    Say ("    rx[$Tag] $Kind ready={0} pid={1} owner=${P}:{2}" -f (Test-Path $ready), $proc.Id, (PortOwner $P))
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
    return $c
}

Say "=========== RUN5: 2x2 MATRIX on port $Port (allow rule x block rule) ==========="
Say "PRE profiles: $(ProfileState)"
Say "PRE owner ${Port}: $(PortOwner $Port)"
$psBlocks = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue |
    Where-Object { (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue).Program -match '(?i)powershell' })
$names = @($psBlocks | ForEach-Object { $_.Name })
Say "powershell block rules: $($names.Count)"
$res = [ordered]@{}
$allowAdded = $false
try {
    Say ""
    Say "--- CELL 1: no allow rule, block rules ON, powershell rx ---"
    $rx = RunRx -Kind ps -P $Port -Sec 7 -Tag 'R5_c1_ps_plain'
    Say "    sender: $(Send-Via -RemoteB64 $Sender)"
    $res['c1_ps_noRule_blockOn'] = FinishRx -Rx $rx -Tag 'R5_c1'

    Say ""
    Say "--- CELL 2: allow rule ADDED + block rules STILL ON, powershell rx ---"
    try { Remove-NetFirewallRule -DisplayName $R2 -ErrorAction SilentlyContinue } catch {}
    New-NetFirewallRule -DisplayName $R2 -Direction Inbound -Action Allow -Protocol UDP `
        -LocalPort $Port -Program 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' `
        -RemoteAddress 192.168.100.0/24 -Profile Any -Enabled True `
        -Description 'temporary env root-cause probe; removed by script' | Out-Null
    $allowAdded = $true
    Say ("    allow rule created: {0}" -f [bool](Get-NetFirewallRule -DisplayName $R2 -ErrorAction SilentlyContinue))
    $rx = RunRx -Kind ps -P $Port -Sec 7 -Tag 'R5_c2_ps_allow_blockOn'
    Say "    sender: $(Send-Via -RemoteB64 $Sender)"
    $res['c2_ps_allowRule_blockOn'] = FinishRx -Rx $rx -Tag 'R5_c2'

    Say ""
    Say "--- CELL 3: allow rule ADDED + block rules OFF, powershell rx ---"
    foreach ($n in $names) { Set-NetFirewallRule -Name $n -Enabled False }
    Say ("    block rules now: {0}" -f ((@($names | ForEach-Object { (Get-NetFirewallRule -Name $_).Enabled })) -join ','))
    $rx = RunRx -Kind ps -P $Port -Sec 7 -Tag 'R5_c3_ps_allow_blockOff'
    Say "    sender: $(Send-Via -RemoteB64 $Sender)"
    $res['c3_ps_allowRule_blockOff'] = FinishRx -Rx $rx -Tag 'R5_c3'
    foreach ($n in $names) { Set-NetFirewallRule -Name $n -Enabled True }
    Say ("    block rules restored: {0}" -f ((@($names | ForEach-Object { (Get-NetFirewallRule -Name $_).Enabled })) -join ','))

    Say ""
    Say "--- CELL 4: control, python rx (has its own allow rule, block rules ON) ---"
    $rx = RunRx -Kind py -P $Port -Sec 7 -Tag 'R5_c4_py'
    Say "    sender: $(Send-Via -RemoteB64 $Sender)"
    $res['c4_python_control'] = FinishRx -Rx $rx -Tag 'R5_c4'
}
finally {
    Say ""
    Say "--- FINALLY ---"
    if ($allowAdded) { try { Remove-NetFirewallRule -DisplayName $R2 -ErrorAction SilentlyContinue } catch {} }
    foreach ($n in $names) { try { Set-NetFirewallRule -Name $n -Enabled True } catch {} }
    try { Set-NetFirewallProfile -All -Enabled True } catch {}
    Say ("block rules Enabled: {0} (want all True)" -f ((@($names | ForEach-Object { (Get-NetFirewallRule -Name $_).Enabled })) -join ','))
    Say "profiles=$(ProfileState)"
    Say ("leftover ENVPROBE rules={0} (want 0)" -f (@(Get-NetFirewallRule -DisplayName 'ENVPROBE-TMP-*' -ErrorAction SilentlyContinue)).Count)
    Say "owner ${Port}: $(PortOwner $Port)"
}
Say ""
Say "=========== SUMMARY ==========="
foreach ($k in @($res.Keys)) { Say ("  {0,-36} = {1}" -f $k, $res[$k]) }
$script:SW.Stop(); Say ("total={0:F1}s" -f $script:SW.Elapsed.TotalSeconds)
