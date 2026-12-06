# _ssh.ps1 - dot-source helper: Invoke-Remote / Send-File / Get-File for lab hosts
$ErrorActionPreference = 'Stop'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch { }
$script:SSHKEY = 'C:\Users\admin\.ssh\id_ed25519_mcloud'
$script:SSHOPTS = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=10', '-i', $script:SSHKEY)

function Invoke-Remote {
    param([Parameter(Mandatory = $true)][string]$Target,
          [Parameter(Mandatory = $true)][string]$Source,
          [int]$LimitSec = 180)
    $b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Source))
    $cmdArgs = $script:SSHOPTS + @("admin@$Target", "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand $b64")
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'ssh'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.Arguments = ($cmdArgs | ForEach-Object { if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    $ot = $p.StandardOutput.ReadToEndAsync()
    $et = $p.StandardError.ReadToEndAsync()
    $to = -not $p.WaitForExit($LimitSec * 1000)
    if ($to) { try { $p.Kill() } catch { } }
    [pscustomobject]@{
        StdOut   = $ot.GetAwaiter().GetResult()
        StdErr   = $et.GetAwaiter().GetResult()
        TimedOut = $to
        ExitCode = if ($to) { -1 } else { $p.ExitCode }
    }
}

function Send-File {
    param([string]$Target, [string]$Local, [string]$Remote)
    $a = $script:SSHOPTS + @('-O', $Local, "admin@${Target}:$Remote")
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'scp'; $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.Arguments = ($a | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $p = New-Object System.Diagnostics.Process; $p.StartInfo = $psi
    [void]$p.Start()
    $o = $p.StandardOutput.ReadToEnd(); $e = $p.StandardError.ReadToEnd()
    [void]$p.WaitForExit(120000)
    [pscustomobject]@{ StdOut = $o; StdErr = $e; ExitCode = $p.ExitCode }
}

function Get-File {
    param([string]$Target, [string]$Remote, [string]$Local)
    $dir = Split-Path -Parent $Local
    if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $a = $script:SSHOPTS + @('-O', "admin@${Target}:$Remote", $Local)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'scp'; $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
    $psi.Arguments = ($a | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $p = New-Object System.Diagnostics.Process; $p.StartInfo = $psi
    [void]$p.Start()
    $o = $p.StandardOutput.ReadToEnd(); $e = $p.StandardError.ReadToEnd()
    [void]$p.WaitForExit(120000)
    [pscustomobject]@{ StdOut = $o; StdErr = $e; ExitCode = $p.ExitCode }
}
