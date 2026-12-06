$ErrorActionPreference = 'Continue'
$dir = 'C:\Windows\Temp\cap'
$log = Join-Path $dir 'out.txt'
"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8
try {
    Add-Type -AssemblyName System.Windows.Forms,System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    "screen=$($b.Width)x$($b.Height)" | Out-File $log -Append -Encoding utf8
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save((Join-Path $dir 'screen1.png'))
    $g.Dispose(); $bmp.Dispose()
    "png=$((Get-Item (Join-Path $dir 'screen1.png')).Length)" | Out-File $log -Append -Encoding utf8
} catch {
    "ERR $($_.Exception.Message)" | Out-File $log -Append -Encoding utf8
}
"end $(Get-Date -Format o)" | Out-File $log -Append -Encoding utf8
