$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\dlg.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class Y {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public static string D(IntPtr h) {
        var c = new StringBuilder(256); GetClassNameW(h, c, 256);
        var t = new StringBuilder(1024); GetWindowTextW(h, t, 1024);
        RECT r; GetWindowRect(h, out r);
        return "h=" + h.ToInt64() + " cid=" + GetDlgCtrlID(h) + " [" + c + "] [" + t + "] vis=" + IsWindowVisible(h) + " en=" + IsWindowEnabled(h) + " rect=" + r.L + "," + r.T + "," + r.R + "," + r.B;
    }
    public static List<string> Kids(IntPtr p) {
        var l = new List<string>();
        EnumChildWindows(p, (h,x)=>{ l.Add(D(h)); return true; }, IntPtr.Zero);
        return l;
    }
}
"@ -ErrorAction Stop
W "type ok"
foreach ($hid in @(132430,197650,132660,198572,198538)) {
    $h = [IntPtr]$hid
    if (-not [Y]::IsWindow($h)) { W "h=$hid gone"; continue }
    W "=== children of $hid ==="
    W ("  parent: " + [Y]::D($h))
    $kids = [Y]::Kids($h)
    W "  count=$($kids.Count)"
    foreach ($k in $kids) { W ("    " + $k) }
}
W "done"
