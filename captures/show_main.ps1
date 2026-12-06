$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\show.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class W2 {
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern int GetWindowLong(IntPtr h, int idx);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
}
"@ -ErrorAction Stop
W "type ok"

$h = [IntPtr]394236
W ("before: vis=" + [W2]::IsWindowVisible($h) + " iconic=" + [W2]::IsIconic($h) + " style=0x" + ([W2]::GetWindowLong($h, -16)).ToString('X8') + " ex=0x" + ([W2]::GetWindowLong($h, -20)).ToString('X8'))
[void][W2]::ShowWindow($h, 9)   # SW_RESTORE
Start-Sleep -Milliseconds 400
[void][W2]::ShowWindow($h, 5)   # SW_SHOW
Start-Sleep -Milliseconds 400
[void][W2]::BringWindowToTop($h)
[void][W2]::SetForegroundWindow($h)
Start-Sleep -Milliseconds 800
$r = New-Object W2+RECT
[void][W2]::GetWindowRect($h, [ref]$r)
W ("after: vis=" + [W2]::IsWindowVisible($h) + " iconic=" + [W2]::IsIconic($h) + " rect=" + $r.L + "," + $r.T + "," + $r.R + "," + $r.B + " style=0x" + ([W2]::GetWindowLong($h, -16)).ToString('X8'))

# screenshot
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\after_show.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W ("png=" + (Get-Item 'C:\Windows\Temp\cap\after_show.png').Length)
} catch { W "SCRERR $($_.Exception.Message)" }
W "done"
