$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\w.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class X {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public static string D(IntPtr h) {
        var c = new StringBuilder(256); GetClassNameW(h, c, 256);
        var t = new StringBuilder(1024); GetWindowTextW(h, t, 1024);
        RECT r; GetWindowRect(h, out r);
        return "h=" + h.ToInt64() + " cid=" + GetDlgCtrlID(h) + " [" + c + "] [" + t + "] vis=" + IsWindowVisible(h) + " rect=" + r.L + "," + r.T + "," + r.R + "," + r.B;
    }
    public static List<string> AllTop(uint pid) {
        var l = new List<string>();
        EnumWindows((h,p)=>{ uint q; GetWindowThreadProcessId(h,out q); if(q==pid) l.Add(D(h)); return true; }, IntPtr.Zero);
        return l;
    }
    public static List<string> Kids(IntPtr p) {
        var l = new List<string>();
        EnumChildWindows(p, (h,x)=>{ l.Add(D(h)); return true; }, IntPtr.Zero);
        return l;
    }
}
"@ -ErrorAction Stop
W "type ok"
W "--- all windows of TeacherMain ---"
foreach ($x in [X]::AllTop(11232)) { W ("  " + $x) }
W "done"
