param(
    [Parameter(Mandatory=$true)][string]$Script,
    [Parameter(Mandatory=$true)][string]$Out,
    [int]$TimeoutSec = 180
)
$ErrorActionPreference = 'Stop'

if (Test-Path $Out) { Remove-Item $Out -Force -ErrorAction SilentlyContinue }

$inner = @"
`$ErrorActionPreference='Continue'
`$ProgressPreference='SilentlyContinue'
try {
  & '$Script' *>&1 | Out-File -FilePath '$Out' -Encoding utf8
} catch {
  "WRAPPER-ERROR: `$(`$_.Exception.Message)" | Out-File -FilePath '$Out' -Append -Encoding utf8
}
"COMPLETE" | Out-File -FilePath '$Out' -Append -Encoding utf8
"@

$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($inner))
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName        = 'powershell.exe'
$psi.Arguments       = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $enc"
$psi.Verb            = 'runas'
$psi.UseShellExecute = $true
$psi.WindowStyle     = 'Hidden'

$sw = [Diagnostics.Stopwatch]::StartNew()
$p  = [System.Diagnostics.Process]::Start($psi)
$ok = $p.WaitForExit($TimeoutSec * 1000)
$sw.Stop()

if (-not $ok) {
    try { $p.Kill() } catch {}
    "ELEV-TIMEOUT after $($sw.Elapsed.TotalSeconds.ToString('F1'))s" | Write-Output
}

Write-Output "elev_exit=$($p.ExitCode) elapsed=$($sw.Elapsed.TotalSeconds.ToString('F1'))s out=$Out"
if (Test-Path $Out) {
    Write-Output "----- BEGIN $([IO.Path]::GetFileName($Out)) -----"
    Get-Content $Out -Encoding utf8
    Write-Output "----- END -----"
} else {
    Write-Output "NO OUTPUT FILE PRODUCED"
}
