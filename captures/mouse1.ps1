$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\mouse.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class M {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern bool GetCursorPos(out POINT p);
    [DllImport("user32.dll")] public static extern void mouse_event(uint flags, uint dx, uint dy, uint data, UIntPtr extra);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr WindowFromPoint(POINT p);

    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }

    public const uint LEFTDOWN = 0x0002, LEFTUP = 0x0004, RIGHTDOWN = 0x0008, RIGHTUP = 0x0010;

    public static List<string> Popups(uint pid) {
        var l = new List<string>();
        EnumWindows((h, p) => {
            uint q; GetWindowThreadProcessId(h, out q);
            if (q == pid && IsWindowVisible(h)) {
                var c = new StringBuilder(256); GetClassNameW(h, c, 256);
                if (c.ToString() == "#32768" || c.ToString() == "#32770") {
                    RECT r; GetWindowRect(h, out r);
                    var t = new StringBuilder(512); GetWindowTextW(h, t, 512);
                    l.Add(h.ToInt64() + "|" + c + "|" + t + "|rect=" + r.L + "," + r.T + "," + r.R + "," + r.B);
                }
            }
            return true;
        }, IntPtr.Zero);
        return l;
    }
}
"@ -ErrorAction Stop
W "type ok"

function Shot($name) {
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
        $bmp.Save("C:\Windows\Temp\cap\$name", [System.Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose(); $bmp.Dispose()
        W "shot $name"
    } catch { W "SCRERR $($_.Exception.Message)" }
}
function MoveTo([int]$x, [int]$y) {
    [void][M]::SetCursorPos($x, $y)
    Start-Sleep -Milliseconds 120
}
function ClickRight([int]$x, [int]$y) {
    MoveTo $x $y
    [M]::mouse_event([M]::RIGHTDOWN, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 60
    [M]::mouse_event([M]::RIGHTUP, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 500
}
function ClickLeft([int]$x, [int]$y) {
    MoveTo $x $y
    [M]::mouse_event([M]::LEFTDOWN, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 60
    [M]::mouse_event([M]::LEFTUP, 0, 0, 0, [UIntPtr]::Zero)
    Start-Sleep -Milliseconds 500
}

$main = [IntPtr]394236
[void][M]::ShowWindow($main, 9)
[void][M]::ShowWindow($main, 5)
[void][M]::BringWindowToTop($main)
[void][M]::SetForegroundWindow($main)
Start-Sleep -Milliseconds 800
Shot 'f0_restored.png'

# right-click on blank area of the monitor view
ClickRight 600 500
Shot 'f1_rootmenu.png'
$p = [M]::Popups(11232)
W "popups after right click: $($p.Count)"
foreach ($x in $p) { W ("  " + $x) }

# hover over 学生注册(R)
MoveTo 300 389
Start-Sleep -Milliseconds 1400
Shot 'f2_submenu.png'
$p2 = [M]::Popups(11232)
W "popups after hover: $($p2.Count)"
foreach ($x in $p2) { W ("  " + $x) }
W "done"
