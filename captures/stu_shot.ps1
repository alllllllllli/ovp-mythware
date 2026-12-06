$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\stu.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class S {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public static string D(IntPtr h) {
        var t = new StringBuilder(1024); GetWindowTextW(h, t, 1024);
        var c = new StringBuilder(256); GetClassNameW(h, c, 256);
        RECT r; GetWindowRect(h, out r);
        return h.ToInt64() + "|cid=" + GetDlgCtrlID(h) + "|" + c + "|" + t + "|vis=" + IsWindowVisible(h) + "|rect=" + r.L + "," + r.T + "," + r.R + "," + r.B;
    }
    public static List<string> Top() {
        var l = new List<string>();
        EnumWindows((h, p) => {
            if (IsWindowVisible(h)) {
                var c = new StringBuilder(256); GetClassNameW(h, c, 256);
                var t = new StringBuilder(1024); GetWindowTextW(h, t, 1024);
                RECT r; GetWindowRect(h, out r);
                if ((r.R - r.L) > 40 && (r.B - r.T) > 20)
                    l.Add(h.ToInt64() + "|" + c + "|" + t + "|rect=" + r.L + "," + r.T + "," + r.R + "," + r.B);
            }
            return true;
        }, IntPtr.Zero);
        return l;
    }
    public static List<string> Kids(IntPtr p) {
        var l = new List<string>();
        EnumChildWindows(p, (h, x) => { l.Add(D(h)); return true; }, IntPtr.Zero);
        return l;
    }
}
"@ -ErrorAction Stop
W "type ok"

foreach ($w in [S]::Top()) { W ("TOP " + $w) }

# student main dialogs
W "--- dialogs of StudentMain pid 7720 ---"
foreach ($w in [S]::Top()) {
    if ($w -match 'CSignin|签到') { W ("MATCH " + $w) }
}

# screenshot
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\student_screen.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W ("png=" + (Get-Item 'C:\Windows\Temp\cap\student_screen.png').Length)
} catch { W "SCRERR $($_.Exception.Message)" }
W "done"
