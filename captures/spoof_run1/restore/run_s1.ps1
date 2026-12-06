#!/usr/bin/env pwsh
# run_s1.ps1 - upload a payload script to the teacher host, run it in session 1 via
# the SYSTEM one-shot task -> runin.ps1 -> CreateProcessAsUser chain, then report.
param(
    [Parameter(Mandatory = $true)][string]$Payload,
    [string]$Target = '192.168.100.108',
    [int]$TaskWait = 34,
    [string]$LogName = 's1diag2.log'
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
. ([scriptblock]::Create((Get-Content -Raw (Join-Path $here '_ssh.ps1'))))

$p = Send-File -Target $Target -Local (Resolve-Path $Payload).Path -Remote ("C:/Windows/Temp/" + (Split-Path -Leaf $Payload))
if ($p.ExitCode -ne 0) { throw "scp payload failed: $($p.StdErr)" }
$lp = Send-File -Target $Target -Local (Join-Path $here 's1exec.ps1') -Remote 'C:/Windows/Temp/s1exec.ps1'
if ($lp.ExitCode -ne 0) { throw "scp launcher failed: $($lp.StdErr)" }

$src = @"
`$tn='DshSx'
Set-Content -LiteralPath 'C:\Windows\Temp\s1target.txt' -Value 'C:\Windows\Temp\$(Split-Path -Leaf $Payload)' -Encoding ASCII
& schtasks /delete /tn `$tn /f 2>&1 | Out-Null
Remove-Item 'C:\Windows\Temp\s1exec.log' -EA SilentlyContinue
& schtasks /create /tn `$tn /tr "powershell -NoProfile -ExecutionPolicy Bypass -File C:\Windows\Temp\s1exec.ps1" /sc ONCE /st 23:58 /ru SYSTEM /rl HIGHEST /f 2>&1 | Out-Null
'CREATE_EXIT=' + `$LASTEXITCODE
& schtasks /run /tn `$tn 2>&1 | Out-Null
'RUN_EXIT=' + `$LASTEXITCODE
Start-Sleep -Seconds $TaskWait
& schtasks /delete /tn `$tn /f 2>&1 | Out-Null
'--- s1exec.log ---'
if(Test-Path 'C:\Windows\Temp\s1exec.log'){ Get-Content 'C:\Windows\Temp\s1exec.log' -Encoding UTF8 -Raw } else { 'S1EXEC LOG MISSING' }
'--- payload log tail ---'
if(Test-Path 'C:\Windows\Temp\cap\$LogName'){ Get-Content 'C:\Windows\Temp\cap\$LogName' -Encoding UTF8 -Raw }
"@
$r = Invoke-Remote -Target $Target -Source $src -LimitSec (60 + $TaskWait)
$r.StdOut
