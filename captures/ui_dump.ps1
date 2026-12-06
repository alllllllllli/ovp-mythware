$ErrorActionPreference = 'Continue'
$out = 'C:\Windows\Temp\cap\ui_dump.txt'
"=== ui dump $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId) ===" | Out-File $out -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class UIDump {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern IntPtr GetMenu(IntPtr h);
    [DllImport("user32.dll")] public static extern int GetMenuItemCount(IntPtr hMenu);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetMenuStringW(IntPtr hMenu, uint item, StringBuilder s, int n, uint flags);
    [DllImport("user32.dll")] public static extern IntPtr GetSubMenu(IntPtr hMenu, int pos);
    [DllImport("user32.dll")] public static extern uint GetMenuItemID(IntPtr hMenu, int pos);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);

    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }

    public static string Describe(IntPtr h) {
        var t = new StringBuilder(512); GetWindowTextW(h, t, 512);
        var c = new StringBuilder(256); GetClassNameW(h, c, 256);
        RECT r; GetWindowRect(h, out r);
        return string.Format("h={0} cid={1} class={2} text=[{3}] vis={4} en={5} rect={6},{7},{8},{9}",
            h.ToInt64(), GetDlgCtrlID(h), c, t, IsWindowVisible(h), IsWindowEnabled(h), r.L, r.T, r.R, r.B);
    }

    public static List<string> Children(IntPtr parent) {
        var list = new List<string>();
        EnumChildWindows(parent, (h, l) => { list.Add(Describe(h)); return true; }, IntPtr.Zero);
        return list;
    }

    // recursive menu dump
    static void MenuRec(IntPtr hMenu, int depth, List<string> list) {
        int n = GetMenuItemCount(hMenu);
        for (int i = 0; i < n; i++) {
            var sb = new StringBuilder(512);
            GetMenuStringW(hMenu, (uint)i, sb, 512, 0x400); // MF_BYPOSITION
            uint id = GetMenuItemID(hMenu, i);
            list.Add(new string(' ', depth * 2) + "item[" + i + "] id=" + id + " text=[" + sb + "]");
            IntPtr sub = GetSubMenu(hMenu, i);
            if (sub != IntPtr.Zero) MenuRec(sub, depth + 1, list);
        }
    }
    public static List<string> Menu(IntPtr hWnd) {
        var list = new List<string>();
        IntPtr m = GetMenu(hWnd);
        if (m == IntPtr.Zero) { list.Add("NO MENU"); return list; }
        MenuRec(m, 0, list);
        return list;
    }
}
"@ -ErrorAction Stop
"type ok" | Out-File $out -Append -Encoding utf8

$targets = @(394236, 132916, 132914, 132912, 132360)
foreach ($t in $targets) {
    $h = [IntPtr]$t
    if (-not [UIDump]::IsWindow($h)) { "h=$t NOT A WINDOW" | Out-File $out -Append -Encoding utf8; continue }
    "--- window $t ---" | Out-File $out -Append -Encoding utf8
    [UIDump]::Describe($h) | Out-File $out -Append -Encoding utf8
    "  menu:" | Out-File $out -Append -Encoding utf8
    [UIDump]::Menu($h) | ForEach-Object { "    $_" } | Out-File $out -Append -Encoding utf8
    "  children:" | Out-File $out -Append -Encoding utf8
    [UIDump]::Children($h) | ForEach-Object { "    $_" } | Out-File $out -Append -Encoding utf8
}

# Also enumerate all top-level windows owned by pid 11232 fresh
"--- fresh top-level of pid 11232 ---" | Out-File $out -Append -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class TopEnum {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public static List<string> ForPid(uint pid) {
        var list = new List<string>();
        EnumWindows((h, l) => {
            uint p; GetWindowThreadProcessId(h, out p);
            if (p == pid) {
                var t = new StringBuilder(512); GetWindowTextW(h, t, 512);
                var c = new StringBuilder(256); GetClassNameW(h, c, 256);
                RECT r; GetWindowRect(h, out r);
                list.Add(string.Format("h={0} class={1} text=[{2}] vis={3} rect={4},{5},{6},{7}", h.ToInt64(), c, t, IsWindowVisible(h), r.L, r.T, r.R, r.B));
            }
            return true;
        }, IntPtr.Zero);
        return list;
    }
}
"@ -ErrorAction Stop
[TopEnum]::ForPid(11232) | ForEach-Object { "  $_" } | Out-File $out -Append -Encoding utf8

"=== done ===" | Out-File $out -Append -Encoding utf8
