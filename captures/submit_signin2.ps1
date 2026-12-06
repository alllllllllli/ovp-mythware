$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\submit2.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class J {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    public const uint LD = 0x0002, LU = 0x0004;
    public static void Click(int x, int y) {
        SetCursorPos(x, y); System.Threading.Thread.Sleep(120);
        mouse_event(LD, 0, 0, 0, UIntPtr.Zero); System.Threading.Thread.Sleep(70);
        mouse_event(LU, 0, 0, 0, UIntPtr.Zero);
    }
    public static void Type(string s) {
        foreach (char ch in s) {
            byte vk = 0; bool shift = false;
            if (ch >= '0' && ch <= '9') vk = (byte)(0x30 + (ch - '0'));
            else if (ch >= 'a' && ch <= 'z') vk = (byte)(0x41 + (ch - 'a'));
            else if (ch >= 'A' && ch <= 'Z') { vk = (byte)(0x41 + (ch - 'A')); shift = true; }
            if (vk == 0) continue;
            if (shift) keybd_event(0x10, 0, 0, UIntPtr.Zero);
            keybd_event(vk, 0, 0, UIntPtr.Zero); System.Threading.Thread.Sleep(40);
            keybd_event(vk, 0, 2, UIntPtr.Zero);
            if (shift) keybd_event(0x10, 0, 2, UIntPtr.Zero);
            System.Threading.Thread.Sleep(60);
        }
    }
    public static void Key(byte vk) {
        keybd_event(vk, 0, 0, UIntPtr.Zero); System.Threading.Thread.Sleep(40);
        keybd_event(vk, 0, 2, UIntPtr.Zero);
    }
}
"@ -ErrorAction Stop
W "type ok"

$h = [IntPtr]131406
[void][J]::ShowWindow($h, 9)
[void][J]::BringWindowToTop($h)
[void][J]::SetForegroundWindow($h)
Start-Sleep -Milliseconds 600

# click name field (already focused per screenshot) - click to be safe
W "click name field (640,455)"
[J]::Click(640, 455)
Start-Sleep -Milliseconds 400
W "typing TESTUSER"
[J]::Type("TESTUSER")
Start-Sleep -Milliseconds 500
[J]::Key(0x09)
Start-Sleep -Milliseconds 500

try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\signin2_filled.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W "shot filled2"
} catch { W "SCRERR $($_.Exception.Message)" }

W "click signin (640,594)"
[J]::Click(640, 594)
Start-Sleep -Milliseconds 2000

try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\signin2_after.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W "shot after2"
} catch { W "SCRERR $($_.Exception.Message)" }
W "done"
