$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\menu.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class Q {
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern IntPtr PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte sc, uint f, UIntPtr e);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr GetMenu(IntPtr h);
    [DllImport("user32.dll")] public static extern int GetMenuItemCount(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetMenuStringW(IntPtr h, uint i, StringBuilder s, int n, uint f);
    [DllImport("user32.dll")] public static extern uint GetMenuItemID(IntPtr h, int i);
    [DllImport("user32.dll")] public static extern IntPtr GetSubMenu(IntPtr h, int i);
    [DllImport("user32.dll")] public static extern bool GetMenuItemRect(IntPtr hwnd, IntPtr hmenu, uint item, out RECT r);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public static void AltKey(byte vk) {
        keybd_event(0x12, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(60);
        keybd_event(vk, 0, 0, UIntPtr.Zero);
        System.Threading.Thread.Sleep(60);
        keybd_event(vk, 0, 2, UIntPtr.Zero);
        System.Threading.Thread.Sleep(60);
        keybd_event(0x12, 0, 2, UIntPtr.Zero);
    }
    public static List<string> DumpMenu(IntPtr hwnd, IntPtr hmenu, int depth) {
        var l = new List<string>();
        if (hmenu == IntPtr.Zero) return l;
        int n = GetMenuItemCount(hmenu);
        for (int i = 0; i < n; i++) {
            var sb = new StringBuilder(1024);
            GetMenuStringW(hmenu, (uint)i, sb, 1024, 0x400);
            uint id = GetMenuItemID(hmenu, i);
            l.Add(new string(' ', depth * 2) + "[" + i + "] id=" + id + " text=[" + sb + "]");
            IntPtr sub = GetSubMenu(hmenu, i);
            if (sub != IntPtr.Zero) l.AddRange(DumpMenu(hwnd, sub, depth + 1));
        }
        return l;
    }
}
"@ -ErrorAction Stop
W "type ok"

$main = [IntPtr]394236
[void][Q]::BringWindowToTop($main)
[void][Q]::SetForegroundWindow($main)
Start-Sleep -Milliseconds 800

W "--- GetMenu(main) ---"
$m = [Q]::GetMenu($main)
W ("menu handle = " + $m.ToInt64())
if ($m -ne [IntPtr]::Zero) {
    foreach ($x in [Q]::DumpMenu($main, $m, 0)) { W $x }
} else {
    W "no menu - trying WM_GETMENU / alt key"
    # press Alt to reveal menu bar
    [Q]::AltKey(0x12)
    Start-Sleep -Milliseconds 800
    W "after Alt press"
}
W "done"
