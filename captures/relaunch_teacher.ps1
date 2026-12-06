# 教师机：通过已验证的 DshSys2 机制在 session 1 拉起 TeacherMain.exe
$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\relaunch.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"=== relaunch $(Get-Date -Format o) ===" | Out-File $log -Encoding utf8

# 找到安装目录（中文名，用通配符枚举，不要硬编码）
$dir = (Get-ChildItem 'C:\Program Files (x86)\Mythware' -Directory | Select-Object -First 1).FullName
$exe = Join-Path $dir 'TeacherMain.exe'
W "dir=$dir"
W "exe=$exe exists=$(Test-Path $exe)"
if (-not (Test-Path $exe)) { W "ABORT: exe not found"; exit 1 }

# 写 launch.txt（sys_launch2.ps1 会读它），用引号包住带空格的路径
$cmd = '"' + $exe + '"'
Set-Content -Path 'C:\Windows\Temp\cap\launch.txt' -Value $cmd -Encoding UTF8
W "launch.txt=$cmd"

# 触发计划任务（以 SYSTEM 注入 session1 的 explorer token）
schtasks /run /tn DshSys2 2>&1 | Out-File $log -Append -Encoding utf8
W "task triggered"

# 等 12 秒看进程
Start-Sleep -Seconds 12
$p = Get-Process TeacherMain -ErrorAction SilentlyContinue
if ($p) {
    $p | ForEach-Object { W ("UP pid=" + $_.Id + " session=" + $_.SessionId + " start=" + $_.StartTime) }
} else {
    W "STILL NOT RUNNING"
}
W "done"
