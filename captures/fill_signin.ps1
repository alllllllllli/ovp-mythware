$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\fill.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class F {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public static string D(IntPtr h) {
        var t = new StringBuilder(1024); GetWindowTextW(h, t, 1024);
        var c = new StringBuilder(256); GetClassNameW(h, c, 256);
        RECT r; GetWindowRect(h, out r);
        return h.ToInt64() + "|cid=" + GetDlgCtrlID(h) + "|" + c + "|" + t + "|vis=" + IsWindowVisible(h) + "|rect=" + r.L + "," + r.T + "," + r.R + "," + r.B;
    }
    public static List<string> FindSignin(uint pid) {
        var l = new List<string>();
        EnumWindows((h, p) => {
            uint q; GetWindowThreadProcessId(h, out q);
            if (q == pid) {
                var c = new StringBuilder(256); GetClassNameW(h, c, 256);
                if (c.ToString() == "Afx:00400000:208" && IsWindowVisible(h)) l.Add(h.ToInt64() + "|" + D(h));
            }
            return true;
        }, IntPtr.Zero);
        return l;
    }
}
"@ -ErrorAction Stop
W "type ok"

# find the signin window of StudentMain
$cands = [F]::FindSignin(7720)
W "signin candidates: $($cands.Count)"
foreach ($c in $cands) { W ("  " + $c) }
if ($cands.Count -eq 0) { W "NO WINDOW"; exit }

$hwndStr = $cands[0].Split('|')[0]
$hwnd = [IntPtr][int64]$hwndStr
W "target hwnd=$($hwnd.ToInt64())"

[void][F]::ShowWindow($hwnd, 9)
[void][F]::BringWindowToTop($hwnd)
[void][F]::SetForegroundWindow($hwnd)
Start-Sleep -Milliseconds 500

W "--- children ---"
foreach ($k in [F]::Kids($hwnd)) { W ("  " + $k) }
W "done"
