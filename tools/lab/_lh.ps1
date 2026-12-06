# _lh.ps1 -- local-side helper used while building the lab harness.
# Not part of the 4 delivered scripts; they are self-contained.
$script:LHKey  = 'C:\Users\admin\.ssh\id_ed25519_mcloud'
$script:LHOpts = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=no','-o','LogLevel=ERROR','-i',$script:LHKey)

function ConvertTo-B64Utf16([string]$Text) {
    [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Text))
}

# Run a PowerShell source string on the remote host through EncodedCommand.
function Invoke-RemotePs {
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Source,
        [int]$TimeoutSec = 120
    )
    $b64 = ConvertTo-B64Utf16 $Source
    $args = @($script:LHOpts) + @("admin@$Target", "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand $b64")
    $raw = & ssh @args 2>&1 | Out-String
    return $raw
}

# Run a local .ps1 file's text on the remote host.
function Invoke-RemotePsFile {
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Path,
        [int]$TimeoutSec = 120
    )
    $src = [IO.File]::ReadAllText((Resolve-Path $Path), [Text.Encoding]::UTF8)
    return Invoke-RemotePs -Target $Target -Source $src -TimeoutSec $TimeoutSec
}

function Get-RemoteTemp {
    param([Parameter(Mandatory)][string]$Target)
    $r = Invoke-RemotePs -Target $Target -Source 'Write-Output $env:TEMP'
    return ($r -split "`r?`n" | Where-Object { $_ -match '^[A-Z]:\\' } | Select-Object -First 1)
}

function Send-File {
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Local,
        [Parameter(Mandatory)][string]$Remote
    )
    $a = @('-O') + $script:LHOpts + @($Local, "admin@${Target}:$Remote")
    & scp @a 2>&1 | Out-String
}

function Receive-File {
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Remote,
        [Parameter(Mandatory)][string]$Local
    )
    $a = @('-O') + $script:LHOpts + @("admin@${Target}:$Remote", $Local)
    & scp @a 2>&1 | Out-String
}
