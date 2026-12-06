$ErrorActionPreference='SilentlyContinue'
Write-Output "=== Mythware install dir ==="
$base = 'C:\Program Files (x86)\Mythware'
Get-ChildItem $base -Directory | Select-Object -ExpandProperty FullName
Write-Output "=== TeacherMain.exe candidates ==="
Get-ChildItem $base -Recurse -Filter TeacherMain.exe -ErrorAction SilentlyContinue |
    Select-Object FullName, Length, LastWriteTime | Format-List
Write-Output "=== shortcuts on desktop / start menu ==="
Get-ChildItem 'C:\Users\admin\Desktop','C:\Users\Public\Desktop','C:\ProgramData\Microsoft\Windows\Start Menu' -Recurse -Include *.lnk -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -match '教师|Teacher|课堂' } | Select-Object FullName | Format-List
