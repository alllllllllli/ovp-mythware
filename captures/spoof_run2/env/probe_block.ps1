$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$Root   = 'C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\spoof_run2\env'
$Art    = Join-Path $Root 'artifacts'
$Py     = 'C:\Users\admin\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
$Key    = "$env:USERPROFILE\.ssh\id_ed25519_mcloud"
$Peer   = '192.168.100.165'
$RXPS   = Join-Path $Root 'rx_udp.ps1'
$Log    = Join-Path $Art 'probe_block_log.txt'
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

function RunPsRx {
    param([double]$Sec, [string]$Tag)
    $out = Join-Path $Art "rx_$Tag.jsonl"; $ready = Join-Path $Art "ready_$Tag.json"
    Remove-Item $out,$ready -Force -ErrorAction SilentlyContinue
    $ar = @('-NoProfile','-ExecutionPolicy','Bypass','-File',$RXPS,'-Port','4705','-Seconds',$Sec,
            '-Out',$out,'-Ready',$ready,'-Label',"ps-$Tag")
    $proc = Start-Process powershell.exe -ArgumentList $ar -PassThru -WindowStyle Hidden
    $w = 0; while (-not (Test-Path $ready) -and $w -lt 8000) { Start-Sleep -Milliseconds 100; $w += 100 }
    Say ("    rx[$Tag] ready={0} pid={1}" -f (Test-Path $ready), $proc.Id)
    return [pscustomobject]@{ Proc = $proc; Out = $out }
}
function FinishRx {
    param($Rx, [string]$Tag)
    $null = $Rx.Proc.WaitForExit(30000); Start-Sleep -Milliseconds 200
    $c = 0; $ln = @()
    if (Test-Path $Rx.Out) {
        $ln = @(Get-Content $Rx.Out -Encoding utf8)
        $end = $ln | Where-Object { $_ -match '"kind":"rx-end"' } | Select-Object -Last 1
        if ($end) { $m = [regex]::Match($end,'"count":(\d+)'); if ($m.Success) { $c = [int]$m.Groups[1].Value } }
    }
    Say ("    RESULT[$Tag] received=$c")
    foreach ($l in $ln) { Say "        $l" }
    return $c
}

# =================================================================== 1. full rule dump
Say "=========== BLOCK-RULE ISOLATION PROBE ==========="
Say "PRE profiles: $(ProfileState)"
$dump = Join-Path $Art 'fw_rules_in_verbose.txt'
$raw = & netsh advfirewall firewall show rule name=all dir=in verbose 2>&1
[IO.File]::WriteAllLines($dump, @($raw), $Utf8)
Say "dump lines=$(@($raw).Count) -> $dump"

# split into blocks
$blocks = New-Object System.Collections.ArrayList
$cur = $null
foreach ($ln in @($raw)) {
    if ($ln -match '^\s*(规则名称|Rule Name)\s*:') {
        if ($cur) { [void]$blocks.Add(($cur -join "`n")) }
        $cur = New-Object System.Collections.ArrayList
    }
    if ($cur) { [void]$cur.Add($ln) }
}
if ($cur) { [void]$blocks.Add(($cur -join "`n")) }
Say "parsed rule blocks=$($blocks.Count)"

Say ""
Say "--- rules mentioning python ---"
$pyBlocks = @($blocks | Where-Object { $_ -match '(?i)python' })
Say "count=$($pyBlocks.Count)"
foreach ($b in $pyBlocks) {
    $nm = ([regex]::Match($b,'(?:规则名称|Rule Name)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $en = ([regex]::Match($b,'(?:已启用|Enabled)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $dr = ([regex]::Match($b,'(?:方向|Direction)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $ac = ([regex]::Match($b,'(?:操作|Action)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $pr = ([regex]::Match($b,'(?:协议|Protocol)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $lp = ([regex]::Match($b,'(?:本地端口|LocalPort)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $ra = ([regex]::Match($b,'(?:远程 IP|RemoteIP)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $pf = ([regex]::Match($b,'(?:配置文件|Profiles)\s*:\s*(.+)')).Groups[1].Value.Trim()
    Say "  [$en/$ac/$dr] $nm"
    Say "      proto=$pr lport=$lp raddr=$ra profiles=$pf"
}

Say ""
Say "--- rules mentioning 4705 or 5512 ---"
$portBlocks = @($blocks | Where-Object { $_ -match '4705|5512' })
Say "count=$($portBlocks.Count)"
foreach ($b in $portBlocks) {
    $nm = ([regex]::Match($b,'(?:规则名称|Rule Name)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $en = ([regex]::Match($b,'(?:已启用|Enabled)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $ac = ([regex]::Match($b,'(?:操作|Action)\s*:\s*(.+)')).Groups[1].Value.Trim()
    Say "  [$en/$ac] $nm"
}

Say ""
Say "--- enabled inbound BLOCK rules (full) ---"
$blkBlocks = @($blocks | Where-Object { $_ -match '(?m)(?:操作|Action)\s*:\s*Block' })
foreach ($b in $blkBlocks) {
    $nm = ([regex]::Match($b,'(?:规则名称|Rule Name)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $en = ([regex]::Match($b,'(?:已启用|Enabled)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $pf = ([regex]::Match($b,'(?:配置文件|Profiles)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $pr = ([regex]::Match($b,'(?:协议|Protocol)\s*:\s*(.+)')).Groups[1].Value.Trim()
    $pg = ([regex]::Match($b,'(?:程序|Program)\s*:\s*(.+)')).Groups[1].Value.Trim()
    Say "  [$en] $nm profiles=$pf proto=$pr prog=$pg"
}

# =================================================================== 2. locate PS block rules
$psBlocks = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction SilentlyContinue |
    Where-Object { (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $_ -ErrorAction SilentlyContinue).Program -match '(?i)powershell' })
Say ""
Say "powershell block rules found=$($psBlocks.Count)"
foreach ($r in $psBlocks) {
    $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r
    Say ("  Name={0}" -f $r.Name)
    Say ("  DisplayName={0} proto={1} prof={2} enabled={3}" -f $r.DisplayName, $pf.Protocol, $r.Profile, $r.Enabled)
}
$udpBlock = $psBlocks | Where-Object { (Get-NetFirewallPortFilter -AssociatedNetFirewallRule $_).Protocol -eq 'UDP' } | Select-Object -First 1

# =================================================================== 3. D2 all profiles off
Say ""
Say "--- D2: ALL profiles disabled, rx = powershell.exe ---"
$wsw = [Diagnostics.Stopwatch]::StartNew()
Set-NetFirewallProfile -All -Enabled False
Say "    profiles=$(ProfileState)"
$rx = RunPsRx -Sec 8 -Tag 'D2_ps_alloff'
$so = Send-Via -RemoteB64 $UnicastB64
Say "    sender: $so"
$d2 = FinishRx -Rx $rx -Tag 'D2'
Set-NetFirewallProfile -All -Enabled True
$wsw.Stop()
Say ("    window CLOSED duration={0}s profiles={1}" -f [math]::Round($wsw.Elapsed.TotalSeconds,2), (ProfileState))

# =================================================================== 4. D3 disable only that block rule
Say ""
Say "--- D3: all profiles ON, temporarily disable the powershell UDP BLOCK rule, rx = powershell.exe ---"
$d3 = -1
if ($udpBlock) {
    $bn = $udpBlock.Name
    Say "    target rule Name=$bn DisplayName=$($udpBlock.DisplayName) was Enabled=$($udpBlock.Enabled)"
    try {
        Set-NetFirewallRule -Name $bn -Enabled False
        $now = Get-NetFirewallRule -Name $bn
        Say "    now Enabled=$($now.Enabled)"
        $rx = RunPsRx -Sec 8 -Tag 'D3_ps_blockoff'
        $so = Send-Via -RemoteB64 $UnicastB64
        Say "    sender: $so"
        $d3 = FinishRx -Rx $rx -Tag 'D3'
    } finally {
        Set-NetFirewallRule -Name $bn -Enabled True
        $now2 = Get-NetFirewallRule -Name $bn
        Say "    RESTORED Enabled=$($now2.Enabled) DisplayName=$($now2.DisplayName)"
    }
} else { Say "    no UDP powershell block rule found" }

# =================================================================== 5. final state
Say ""
Say "--- FINAL ---"
Say "profiles=$(ProfileState)"
$pc = @(Get-NetFirewallRule -DisplayName 'ENVPROBE-TMP-*' -ErrorAction SilentlyContinue).Count
Say "leftover ENVPROBE rules=$pc (expect 0)"
if ($udpBlock) { Say "powershell UDP block rule Enabled=$((Get-NetFirewallRule -Name $udpBlock.Name).Enabled) (expect True)" }
Say ""
Say "D2_ps_allprofiles_off = $d2"
Say "D3_ps_blockrule_off   = $d3"
$script:SW.Stop()
Say ("total={0:F1}s" -f $script:SW.Elapsed.TotalSeconds)
