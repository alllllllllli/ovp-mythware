function Invoke-RemotePs {
    param([Parameter(Mandatory=$true)][string]$Ip, [Parameter(Mandatory=$true)][string]$Source, [int]$LimitSec = 120)
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($Source))
    $out = ssh -i C:\Users\admin\.ssh\id_ed25519_mcloud -o BatchMode=yes -o StrictHostKeyChecking=no -o LogLevel=ERROR -o ConnectTimeout=10 admin@$Ip "powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand $b64" 2>&1
    return ($out -join "`n")
}