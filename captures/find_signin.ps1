$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\find.signin.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class FS {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public static string D(IntPtr h){ var c=new StringBuilder(256); GetClassNameW(h,c,256); var t=new StringBuilder(1024); GetWindowTextW(h,t,1024);
        RECT r; GetWindowRect(h,out r);
        return h.ToInt64()+"|"+c+"|"+t+"|vis="+IsWindowVisible(h)+"|rect="+r.L+","+r.T+","+r.R+","+r.B; }
    public static List<string> All() { var l=new List<string>(); EnumWindows((h,p)=>{ l.Add(D(h)); return true; }, IntPtr.Zero); return l; }
}
"@ -ErrorAction Stop
W "type ok"
$found = @()
foreach ($x in [FS]::All()) {
    if ($x -match '\|[^|]*\|[^|]*(签到|签 到)[^|]*\|') {
        W ("HIT " + $x)
        $found += $x
    }
}
if ($found.Count -eq 0) {
    W "no window with 签到 in title"
    # try any window with big size that is #32770 of pid 11232
    foreach ($x in [FS]::All()) {
        if ($x -match '#32770' -and $x -match 'vis=True') { W ("CAND " + $x) }
    }
} else {
    foreach ($f in $found) {
        $h = [IntPtr][int64]$f.Split('|')[0]
        W "restoring $($h.ToInt64())"
        [void][FS]::ShowWindow($h, 9)
        [void][FS]::ShowWindow($h, 5)
        [void][FS]::BringWindowToTop($h)
        [void][FS]::SetForegroundWindow($h)
        Start-Sleep -Milliseconds 700
    }
}
W "done"
