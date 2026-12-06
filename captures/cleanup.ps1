$ErrorActionPreference='SilentlyContinue'
foreach ($f in @('C:\Windows\Temp\signin_loop.ps1','C:\Windows\Temp\Send-Signin.ps1','C:\Windows\Temp\mythware_signin.py')) {
    if (Test-Path $f) { Remove-Item $f -Force; Write-Output ("removed " + $f) }
}
Write-Output "--- remaining in Temp ---"
Get-ChildItem 'C:\Windows\Temp\*.ps1','C:\Windows\Temp\*.py' | Select-Object -ExpandProperty Name
