$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\chk.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class CK {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public static string D(IntPtr h){ var c=new StringBuilder(256); GetClassNameW(h,c,256); var t=new StringBuilder(1024); GetWindowTextW(h,t,1024);
        RECT r; GetWindowRect(h,out r);
        return h.ToInt64()+"|cid="+GetDlgCtrlID(h)+"|"+c+"|"+t+"|vis="+IsWindowVisible(h)+"|rect="+r.L+","+r.T+","+r.R+","+r.B; }
    public static List<string> VisibleAll() {
        var l=new List<string>();
        EnumWindows((h,p)=>{ if(IsWindowVisible(h)){ RECT r; GetWindowRect(h,out r);
            if(r.R-r.L>50 && r.B-r.T>40) l.Add(D(h)); } return true; }, IntPtr.Zero);
        return l;
    }
    public static List<string> Kids(IntPtr p){ var l=new List<string>(); EnumChildWindows(p,(h,x)=>{ l.Add(D(h)); return true; }, IntPtr.Zero); return l; }
}
"@ -ErrorAction Stop
W "type ok"
# close any popup menu
foreach ($h in @(526318, 329702, 460774, 526310)) {
    [void][CK]::PostMessageW([IntPtr]$h, 0x0100, [IntPtr]0x1B, [IntPtr]0)
}
Start-Sleep -Milliseconds 500
[void][CK]::PostMessageW([IntPtr]394236, 0x0100, [IntPtr]0x1B, [IntPtr]0)
Start-Sleep -Milliseconds 700
W "--- visible top-level windows ---"
foreach ($x in [CK]::VisibleAll()) { W ("  " + $x) }
W "done"
