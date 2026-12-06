# Smoke test payload for lab_run.ps1. ASCII only so it survives any codepage.
param([string]$Echo = 'default', [int]$SleepMs = 300)
$host_ = $env:COMPUTERNAME
Write-Output ("smoke host=" + $host_ + " echo=" + $Echo + " sleep=" + $SleepMs)
Write-Output ("logdir=" + $env:LAB_LOGDIR)
if ($env:LAB_LOGDIR) {
    $p = Join-Path $env:LAB_LOGDIR 'smoke.log'
    [IO.File]::WriteAllText($p, ("hello from " + $host_ + " echo=" + $Echo), (New-Object Text.UTF8Encoding($false)))
    Write-Output ("wrote " + $p)
}
Start-Sleep -Milliseconds $SleepMs
Write-Error 'this-is-an-intentional-stderr-line'
Write-Output ('done ' + $Echo)
exit 7
