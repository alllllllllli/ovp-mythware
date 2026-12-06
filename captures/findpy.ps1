$ErrorActionPreference = 'Continue'
Write-Output "=== python candidates ==="
foreach ($c in @('python','python3','py')) {
    $p = Get-Command $c -ErrorAction SilentlyContinue
    if ($p) { Write-Output ("{0} -> {1}" -f $c, $p.Source) } else { Write-Output ("{0} -> (none)" -f $c) }
}
Write-Output "=== common paths ==="
foreach ($p in @(
  'C:\Python*\python.exe',
  'C:\Program Files\Python*\python.exe',
  'C:\Users\*\AppData\Local\Programs\Python\Python*\python.exe'
)) {
    Get-ChildItem $p -ErrorAction SilentlyContinue | ForEach-Object { Write-Output $_.FullName }
}
Write-Output "=== DSH runtime on this box? ==="
Get-ChildItem 'C:\Users\*\AppData\Local\Programs\DeepSeek Harness' -ErrorAction SilentlyContinue | ForEach-Object { Write-Output $_.FullName }
Write-Output "=== OS ==="
(Get-CimInstance Win32_OperatingSystem).Caption
[Environment]::OSVersion.VersionString
