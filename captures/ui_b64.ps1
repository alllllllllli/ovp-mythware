$ErrorActionPreference = 'Continue'
$out = 'C:\Windows\Temp\cap\ui_b64.txt'
$lines = New-Object System.Collections.ArrayList

function Add-Line($s) { [void]$lines.Add($s) }

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class U2 {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsZoomed(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern IntPtr GetMenu(IntPtr h);
    [DllImport("user32.dll")] public static extern int GetMenuItemCount(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetMenuStringW(IntPtr h, uint i, StringBuilder s, int n, uint f);
    [DllImport("user32.dll")] public static extern IntPtr GetSubMenu(IntPtr h, int p);
    [DllImport("user32.dll")] public static extern uint GetMenuItemID(IntPtr h, int p);

    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }

    public static string Txt(IntPtr h) { var s = new StringBuilder(1024); GetWindowTextW(h, s, 1024); return s.ToString(); }
    public static string Cls(IntPtr h) { var s = new StringBuilder(256); GetClassNameW(h, s, 256); return s.ToString(); }

    public static List<string> TopWindows(uint pid) {
        var l = new List<string>();
        EnumWindows((h, p) => {
            uint q; GetWindowThreadProcessId(h, out q);
            if (q == pid) {
                RECT r; GetWindowRect(h, out r);
                l.Add(h.ToInt64() + "|" + Cls(h) + "|" + Txt(h) + "|vis=" + IsWindowVisible(h) + "|iconic=" + IsIconic(h) + "|zoomed=" + IsZoomed(h) + "|rect=" + r.L + "," + r.T + "," + r.R + "," + r.B);
            }
            return true;
        }, IntPtr.Zero);
        return l;
    }

    public static List<string> Kids(IntPtr p) {
        var l = new List<string>();
        EnumChildWindows(p, (h, x) => {
            RECT r; GetWindowRect(h, out r);
            l.Add(h.ToInt64() + "|cid=" + GetDlgCtrlID(h) + "|" + Cls(h) + "|" + Txt(h) + "|vis=" + IsWindowVisible(h) + "|en=" + IsWindowEnabled(h) + "|rect=" + r.L + "," + r.T + "," + r.R + "," + r.B);
            return true;
        }, IntPtr.Zero);
        return l;
    }

    static void MenuRec(IntPtr m, int d, List<string> l) {
        int n = GetMenuItemCount(m);
        for (int i = 0; i < n; i++) {
            var sb = new StringBuilder(1024);
            GetMenuStringW(m, (uint)i, sb, 1024, 0x400);
            l.Add(new string(' ', d * 2) + "item[" + i + "]|id=" + GetMenuItemID(m, i) + "|" + sb);
            IntPtr s = GetSubMenu(m, i);
            if (s != IntPtr.Zero) MenuRec(s, d + 1, l);
        }
    }
    public static List<string> Menu(IntPtr h) {
        var l = new List<string>();
        IntPtr m = GetMenu(h);
        if (m == IntPtr.Zero) { l.Add("NO_MENU"); return l; }
        MenuRec(m, 0, l);
        return l;
    }
}
"@ -ErrorAction Stop

Add-Line "PID11232_TOP"
foreach ($w in [U2]::TopWindows(11232)) { Add-Line $w }

Add-Line "MAIN_CHILDREN h=394236"
foreach ($c in [U2]::Kids([IntPtr]394236)) { Add-Line $c }

Add-Line "MAIN_MENU h=394236"
foreach ($m in [U2]::Menu([IntPtr]394236)) { Add-Line $m }

# output each line base64-encoded UTF8 to avoid any codepage mangling
$sb = New-Object System.Text.StringBuilder
foreach ($l in $lines) {
    $b64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($l))
    [void]$sb.AppendLine($b64)
}
[System.IO.File]::WriteAllText($out, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))
