# 连续发送签到底包，便于与教师端签到窗口对齐
param(
    [string]$Teacher = '192.168.100.108',
    [string]$StudentId = '2025001',
    [string]$Name = 'TESTUSER',
    [int]$Seconds = 180,
    [int]$IntervalMs = 5000
)
$ErrorActionPreference = 'Continue'
$script = 'C:\Windows\Temp\Send-Signin.ps1'
$log = 'C:\Windows\Temp\signin_loop.log'
"=== loop start $(Get-Date -Format o) ===" | Out-File $log -Encoding utf8
$deadline = (Get-Date).AddSeconds($Seconds)
$n = 0
while ((Get-Date) -lt $deadline) {
    $n++
    $ts = Get-Date -Format 'HH:mm:ss.fff'
    $out = & powershell -NoProfile -ExecutionPolicy Bypass -File $script `
        -Teacher $Teacher -StudentId $StudentId -Name $Name -Mode signin `
        -Repeat 4 -WaitSeconds 2 2>&1 | Out-String
    $code = $LASTEXITCODE
    "[$ts] #$n exit=$code" | Out-File $log -Append -Encoding utf8
    $out | Out-File $log -Append -Encoding utf8
    Start-Sleep -Milliseconds $IntervalMs
}
"=== loop end $(Get-Date -Format o) count=$n ===" | Out-File $log -Append -Encoding utf8
Write-Output "done count=$n"
