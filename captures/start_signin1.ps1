$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\start.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class N {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hh, bool repaint);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public const uint LD = 0x0002, LU = 0x0004, RD = 0x0008, RU = 0x0010;

    public static void Move(int x, int y) { SetCursorPos(x, y); System.Threading.Thread.Sleep(150); }
    public static void Click(int x, int y) { Move(x, y); mouse_event(LD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(70); mouse_event(LU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(400); }
    public static void RClick(int x, int y) { Move(x, y); mouse_event(RD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(70); mouse_event(RU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(700); }

    public static List<string> Popups(uint pid) {
        var l = new List<string>();
        EnumWindows((h, p) => {
            uint q; GetWindowThreadProcessId(h, out q);
            if (q == pid && IsWindowVisible(h)) {
                var c = new StringBuilder(256); GetClassNameW(h, c, 256);
                if (c.ToString() == "#32768") {
                    RECT r; GetWindowRect(h, out r);
                    l.Add(h.ToInt64() + "|#32768|rect=" + r.L + "," + r.T + "," + r.R + "," + r.B);
                }
            }
            return true;
        }, IntPtr.Zero);
        return l;
    }
}
"@ -ErrorAction Stop
W "type ok"

function Shot($n) {
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
        $bmp.Save("C:\Windows\Temp\cap\$n", [System.Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose(); $bmp.Dispose()
        W "shot $n"
    } catch { W "SCRERR $($_.Exception.Message)" }
}

$main = [IntPtr]394236
[void][N]::ShowWindow($main, 9)
[void][N]::MoveWindow($main, 0, 0, 1280, 760, $true)
[void][N]::BringWindowToTop($main)
[void][N]::SetForegroundWindow($main)
Start-Sleep -Milliseconds 900
Shot 's0_main.png'

# right click on first student thumbnail
W "right-click thumbnail (250,300)"
[N]::RClick(250, 300)
Shot 's1_menu.png'
$p = [N]::Popups(11232)
W "popups: $($p.Count)"
foreach ($x in $p) { W ("  " + $x) }
W "done"
