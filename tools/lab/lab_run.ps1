#Requires -Version 5.1
<#
.SYNOPSIS
    Run a local PowerShell script on a remote lab host and bring back its output.

.DESCRIPTION
    Copies -Script to the remote host's %TEMP%\lab\<run>\ directory, starts it through
    ssh + powershell -EncodedCommand, waits up to -TimeoutSec, then pulls the whole
    remote run directory back to tools\lab\out\<target>\<stamp>\.

    The invoked script receives two environment variables:
        $env:LAB_LOGDIR  - remote directory it should write logs/artifacts into
        $env:LAB_RUN_DIR - the remote run directory
    Everything left in the run directory is retrieved.

    Requires only Windows' own ssh/scp (OpenSSH client). PowerShell 5.1, no modules.

.PARAMETER Target
    Remote IPv4 address, e.g. 192.168.100.165

.PARAMETER Script
    Local .ps1 path to execute remotely.

.PARAMETER Arguments
    Raw command line appended verbatim after the script path. Example:
        -Arguments "-Target 192.168.100.198 -Seconds 10"

.PARAMETER TimeoutSec
    Local wall-clock limit. On expiry the ssh transport is killed and the remote
    powershell process is terminated by command-line match (never StudentMain/TeacherMain).

.PARAMETER SshKey
    Private key path. Default C:\Users\admin\.ssh\id_ed25519_mcloud

.PARAMETER OutRoot
    Local output root. Default <script dir>\out

.EXAMPLE
    .\lab_run.ps1 -Target 192.168.100.165 -Script .\probe.ps1 -Arguments "-Seconds 10" -TimeoutSec 60

.NOTES
    Part of the Mythware lab harness. Read-only with respect to host configuration.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string]$Target,
    [Parameter(Mandatory = $true)][string]$Script,
    [string]$Arguments = '',
    [int]$TimeoutSec = 120,
    [string]$SshKey = "$env:USERPROFILE\.ssh\id_ed25519_mcloud",
    [string]$SshUser = 'admin',
    [string]$OutRoot = (Join-Path $PSScriptRoot 'out'),
    [switch]$KeepRemoteRuns
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$SshOpts = @('-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=10', '-i', $SshKey)

function Write-Step([string]$Message) { Write-Host "[lab_run] $Message" }

function ConvertTo-B64Utf16([string]$Text) {
    [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($Text))
}

function Invoke-SshTimed {
    <# Run ssh with a hard local timeout; returns StdOut/StdErr/ExitCode/TimedOut. #>
    param([string]$RemoteCommand, [int]$LimitSec, [string]$StdOutFile, [string]$StdErrFile)

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'ssh'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $psi.Arguments = (($SshOpts + @("$SshUser@$Target", $RemoteCommand)) | ForEach-Object {
            if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        }) -join ' '

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $proc.StandardInput.Close()

    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()

    $timedOut = -not $proc.WaitForExit($LimitSec * 1000)
    if ($timedOut) {
        try { $proc.Kill() } catch { }
        $proc.WaitForExit(5000) | Out-Null
    }
    $out = ''
    $err = ''
    try { $out = $outTask.GetAwaiter().GetResult() } catch { }
    try { $err = $errTask.GetAwaiter().GetResult() } catch { }
    $code = if ($timedOut) { -1 } else { $proc.ExitCode }

    if ($StdOutFile) { [IO.File]::WriteAllText($StdOutFile, $out, $Utf8NoBom) }
    if ($StdErrFile) { [IO.File]::WriteAllText($StdErrFile, $err, $Utf8NoBom) }

    [pscustomobject]@{ StdOut = $out; StdErr = $err; ExitCode = $code; TimedOut = $timedOut }
}

function Invoke-RemotePowerShell {
    param([string]$Source, [int]$LimitSec = 120)
    $b64 = ConvertTo-B64Utf16 $Source
    Invoke-SshTimed -RemoteCommand "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand $b64" -LimitSec $LimitSec
}

function Invoke-Scp {
    param([string[]]$ScpArgs, [int]$LimitSec = 180)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'scp'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $psi.Arguments = (($SshOpts + $ScpArgs) | ForEach-Object {
            if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
        }) -join ' '
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $o = $proc.StandardOutput.ReadToEnd()
    $e = $proc.StandardError.ReadToEnd()
    if (-not $proc.WaitForExit($LimitSec * 1000)) { try { $proc.Kill() } catch { } }
    [pscustomobject]@{ StdOut = $o; StdErr = $e; ExitCode = $proc.ExitCode }
}

# ---------------------------------------------------------------- preflight
if (-not (Test-Path -LiteralPath $Script)) { throw "Script not found: $Script" }
$Script = (Resolve-Path -LiteralPath $Script).Path
$ScriptName = [IO.Path]::GetFileName($Script)
$Tag = [IO.Path]::GetFileNameWithoutExtension($Script)

$Stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$LocalDir = Join-Path $OutRoot $Target
New-Item -ItemType Directory -Force -Path $LocalDir | Out-Null

Write-Step "target=$Target script=$ScriptName args=<$Arguments> timeout=${TimeoutSec}s"

# ---------------------------------------------------------------- remote temp
$t = Invoke-RemotePowerShell -Source 'Write-Output $env:TEMP' -LimitSec 30
$RemoteTemp = ($t.StdOut -split "`r?`n" | Where-Object { $_ -match '^[A-Za-z]:\\' } | Select-Object -First 1)
if (-not $RemoteTemp) { throw "Could not resolve remote %TEMP% (ssh said: $($t.StdErr)$($t.StdOut))" }
$RemoteLab = "$RemoteTemp\lab"
$RemoteRun = "$RemoteLab\run\$Stamp"
$RemoteScript = "$RemoteLab\src\$ScriptName"

$r = Invoke-RemotePowerShell -Source @"
New-Item -ItemType Directory -Force -Path '$RemoteLab\src','$RemoteRun','$RemoteRun\logs' | Out-Null
Write-Output 'ok'
"@ -LimitSec 30
if ($r.StdOut -notmatch 'ok') { throw "Remote mkdir failed: $($r.StdErr)" }

# ---------------------------------------------------------------- upload
Write-Step "uploading to ${Target}:$RemoteScript"
$up = Invoke-Scp -ScpArgs @('-O', $Script, "${SshUser}@${Target}:$($RemoteScript -replace '\\','/')")
if ($up.ExitCode -ne 0) { throw "scp upload failed: $($up.StdErr)" }

# ---------------------------------------------------------------- remote runner
$ArgB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Arguments))

$runner = @"
`$ErrorActionPreference = 'Continue'
`$RunDir       = '$RemoteRun'
`$LogDir       = Join-Path `$RunDir 'logs'
`$ScriptPath   = '$RemoteScript'
`$ArgLine      = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$ArgB64'))
`$Tag          = '$Tag'
New-Item -ItemType Directory -Force -Path `$RunDir,`$LogDir | Out-Null
`$env:LAB_LOGDIR  = `$LogDir
`$env:LAB_RUN_DIR = `$RunDir
`$idsBefore = @(Get-Process | Select-Object -ExpandProperty Id)
`$t0 = Get-Date
`$text = ''
`$code = 0
`$threw = `$false
try {
    `$expr = "& '`$ScriptPath' `$ArgLine"
    `$text = (Invoke-Expression `$expr 2>&1 | Out-String)
    if (`$null -ne `$LASTEXITCODE) { `$code = `$LASTEXITCODE }
    if (`$Error.Count -gt 0) {
        `$text = `$text + "`n<<ERRORS>>`n"
        foreach (`$e in `$Error) { `$text = `$text + `$e.ToString() + "`n" }
    }
} catch {
    `$threw = `$true
    `$code = 999
    `$text = `$text + "`n<<EXCEPTION>>`n" + (`$_ | Out-String)
}
`$t1 = Get-Date
[IO.File]::WriteAllText((Join-Path `$RunDir (`$Tag + '.out')), `$text, (New-Object Text.UTF8Encoding(`$false)))
[IO.File]::WriteAllText((Join-Path `$RunDir (`$Tag + '.code')), "`$code", (New-Object Text.UTF8Encoding(`$false)))
`$idsAfter = @(Get-Process | Select-Object -ExpandProperty Id)
`$newIds = @(`$idsAfter | Where-Object { `$idsBefore -notcontains `$_ })
`$newProcs = @()
foreach (`$id in `$newIds) { `$p = Get-Process -Id `$id -ErrorAction SilentlyContinue; if (`$p) { `$newProcs += ("{0}:{1}" -f `$p.Id, `$p.ProcessName) } }
`$files = @(Get-ChildItem -LiteralPath `$RunDir -Recurse -File | ForEach-Object { "{0} ({1} B)" -f `$_.FullName.Substring(`$RunDir.Length + 1), `$_.Length })
`$meta = [ordered]@{
    host          = `$env:COMPUTERNAME
    user          = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    script        = `$ScriptPath
    arguments     = `$ArgLine
    start         = `$t0.ToString('o')
    end           = `$t1.ToString('o')
    duration_ms   = [int](`$t1 - `$t0).TotalMilliseconds
    exit_code     = `$code
    threw         = `$threw
    remote_pid    = `$PID
    new_processes = `$newProcs
    files         = `$files
}
[IO.File]::WriteAllText((Join-Path `$RunDir (`$Tag + '.meta.json')), (`$meta | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding(`$false)))
Write-Output ('RUN_DONE code=' + `$code + ' dur_ms=' + `$meta.duration_ms + ' dir=' + `$RunDir)
"@

Write-Step "executing on remote (limit ${TimeoutSec}s)"
$run = Invoke-RemotePowerShell -Source $runner -LimitSec $TimeoutSec

if ($run.TimedOut) {
    Write-Warning "Timeout after ${TimeoutSec}s - killing ssh transport and remote runner"
    $killSrc = @"
`$me = `$PID
`$hits = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { `$_.ProcessId -ne `$me -and `$_.CommandLine -and `$_.CommandLine -like '*$ScriptName*' })
foreach (`$h in `$hits) { try { Stop-Process -Id `$h.ProcessId -Force -ErrorAction Stop; Write-Output ('killed ' + `$h.ProcessId) } catch { Write-Output ('kill-failed ' + `$h.ProcessId + ': ' + `$_.Exception.Message) } }
if (`$hits.Count -eq 0) { Write-Output 'no-remote-runner' }
"@
    $kr = Invoke-RemotePowerShell -Source $killSrc -LimitSec 30
    Write-Step "remote cleanup: $((($kr.StdOut -split "`r?`n" | Where-Object { $_ }) -join '; '))"
}

# ---------------------------------------------------------------- retrieve
Write-Step "retrieving $RemoteRun"
$LocalStampDir = Join-Path $LocalDir $Stamp
if (Test-Path -LiteralPath $LocalStampDir) { Remove-Item -LiteralPath $LocalStampDir -Recurse -Force -ErrorAction SilentlyContinue }
$dl = Invoke-Scp -ScpArgs @('-O', '-r', "${SshUser}@${Target}:$($RemoteRun -replace '\\','/')", $LocalDir)
if ($dl.ExitCode -ne 0) { Write-Warning "scp download reported: $($dl.StdErr)" }

$outFile = Join-Path (Join-Path $LocalDir $Stamp) "$Tag.out"
if (-not (Test-Path -LiteralPath $outFile)) {
    # scp -r places the dir under LocalDir/<stamp>; tolerate a flat layout too
    $alt = Join-Path $LocalDir "$Tag.out"
    if (Test-Path -LiteralPath $alt) { $outFile = $alt }
}
if (Test-Path -LiteralPath $outFile) {
    Write-Host ''
    Write-Host "----- remote output: $outFile -----"
    Write-Host ([IO.File]::ReadAllText($outFile, [Text.Encoding]::UTF8))
    Write-Host "----- end output -----"
} else {
    Write-Warning "No .out file retrieved. ssh stderr: $($run.StdErr)"
}

$exitCode = 0
$codeFile = Join-Path (Join-Path $LocalDir $Stamp) "$Tag.code"
if (-not (Test-Path -LiteralPath $codeFile)) { $codeFile = Join-Path $LocalDir "$Tag.code" }
if (Test-Path -LiteralPath $codeFile) {
    $raw = [IO.File]::ReadAllText($codeFile, [Text.Encoding]::UTF8).Trim()
    if ($raw -match '^-?\d+$') { $exitCode = [int]$raw }
}

if (-not $KeepRemoteRuns) {
    $clean = Invoke-RemotePowerShell -Source "Remove-Item -LiteralPath '$RemoteRun' -Recurse -Force -ErrorAction SilentlyContinue; Write-Output 'cleaned'" -LimitSec 30
    if ($clean.StdOut -notmatch 'cleaned') { Write-Warning "Remote run dir cleanup failed: $($clean.StdErr)" }
}

Write-Step ("done: local=" + (Join-Path $LocalDir $Stamp) + " exit=" + $exitCode + $(if ($run.TimedOut) { " TIMED_OUT" } else { "" }))
if ($run.TimedOut) { exit 124 }
exit $exitCode
