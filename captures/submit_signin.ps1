$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\submit.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class I {
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);

    public const uint LD = 0x0002, LU = 0x0004;

    public static void Click(int x, int y) {
        SetCursorPos(x, y);
        System.Threading.Thread.Sleep(120);
        mouse_event(LD, 0, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(70);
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
            keybd_event(vk, 0, 0, UIntPtr.Zero);
            System.Threading.Thread.Sleep(40);
            keybd_event(vk, 0, 2, UIntPtr.Zero);
            if (shift) keybd_event(0x10, 0, 2, UIntPtr.Zero);
            System.Threading.Thread.Sleep(60);
        }
    }
    public static void Key(byte vk) {
        keybd_event(vk, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(40);
        keybd_event(vk, 0, 2, UIntPtr.Zero);
    }
}
"@ -ErrorAction Stop
W "type ok"

$h = [IntPtr]131406
[void][I]::ShowWindow($h, 9)
[void][I]::BringWindowToTop($h)
[void][I]::SetForegroundWindow($h)
Start-Sleep -Milliseconds 700

# click 学号 field
W "click student id field (640,343)"
[I]::Click(640, 343)
Start-Sleep -Milliseconds 400

# type id
W "typing 2025001"
[I]::Type("2025001")
Start-Sleep -Milliseconds 600

# tab to leave field
[I]::Key(0x09)
Start-Sleep -Milliseconds 800

# screenshot after typing
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\signin_filled.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W "shot filled"
} catch { W "SCRERR $($_.Exception.Message)" }

# click 签到 button
W "click signin button (640,594)"
[I]::Click(640, 594)
Start-Sleep -Milliseconds 1500

try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\signin_after.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W "shot after"
} catch { W "SCRERR $($_.Exception.Message)" }
W "done"
