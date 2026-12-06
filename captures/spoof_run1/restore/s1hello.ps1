'hello from session 1' | Out-File 'C:\Windows\Temp\cap\s1hello.log' -Encoding UTF8
$me = Get-Process -Id $PID
"pid=$PID sess=$($me.SessionId) user=$([Environment]::UserName) name=$($me.ProcessName)" | Out-File 'C:\Windows\Temp\cap\s1hello.log' -Append -Encoding UTF8
"t=$((Get-Date).ToString('HH:mm:ss.fff'))" | Out-File 'C:\Windows\Temp\cap\s1hello.log' -Append -Encoding UTF8
