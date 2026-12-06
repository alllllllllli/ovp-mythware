$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\submit3.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class K {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    public const uint LD = 0x0002, LU = 0x0004;
    public static void Click(int x, int y) {
        SetCursorPos(x, y); System.Threading.Thread.Sleep(150);
        mouse_event(LD, 0, 0, 0, UIntPtr.Zero); System.Threading.Thread.Sleep(80);
        mouse_event(LU, 0, 0, 0, UIntPtr.Zero);
    }
}
"@ -ErrorAction Stop

$h = [IntPtr]131406
[void][K]::ShowWindow($h, 9)
[void][K]::BringWindowToTop($h)
[void][K]::SetForegroundWindow($h)
Start-Sleep -Milliseconds 600
W "click signin button"
[K]::Click(640, 594)
Start-Sleep -Milliseconds 2500

try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\signin3_after.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W "shot"
} catch { W "SCRERR $($_.Exception.Message)" }
W "done"
