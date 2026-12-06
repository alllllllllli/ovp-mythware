$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\probe2.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class P3 {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowExW(IntPtr p, IntPtr c, string cls, string title);
    [DllImport("user32.dll")] public static extern bool EnumWindows(delegate bool (IntPtr h, IntPtr l), IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern IntPtr GetMenu(IntPtr h);
    [DllImport("user32.dll")] public static extern int GetMenuItemCount(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetMenuStringW(IntPtr h, uint i, StringBuilder s, int n, uint f);
    [DllImport("user32.dll")] public static extern uint GetMenuItemID(IntPtr h, int i);
    [DllImport("user32.dll")] public static extern IntPtr GetSubMenu(IntPtr h, int i);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }

    public static string D(IntPtr h) {
        var t = new StringBuilder(512); GetWindowTextW(h, t, 512);
        var c = new StringBuilder(256); GetClassNameW(h, c, 256);
        RECT r; GetWindowRect(h, out r);
        uint pid; GetWindowThreadProcessId(h, out pid);
        return h.ToInt64() + "|pid=" + pid + "|" + c + "|" + t + "|vis=" + IsWindowVisible(h) + "|rect=" + r.L + "," + r.T + "," + r.R + "," + r.B;
    }
}
"@ -ErrorAction Stop
W "type ok"

# all windows of pid 11232 that are #32768 or #32770 recently
W "--- dialogs (#32770) of pid 11232 ---"
$list = New-Object System.Collections.ArrayList
[void][P3]::EnumWindows({
    param($h, $l)
    $sb = New-Object System.Text.StringBuilder 512
    [void][P3]::GetClassNameW($h, $sb, 512)
    $cn = $sb.ToString()
    $pn = New-Object System.Text.StringBuilder 256
    [void][P3]::GetClassNameW($h, $pn, 256)
    $wpid = 0
    [void][P3]::GetWindowThreadProcessId($h, [ref]$wpid)
    if ($wpid -eq 11232 -and ($cn -eq '#32770' -or $cn -eq '#32768')) {
        [void]$list.Add(([P3]::D($h)))
    }
    return $true
}, [IntPtr]::Zero)
foreach ($x in $list) { W ("  " + $x) }

# try right-click on a student icon more precisely: send WM_CONTEXTMENU to the list container 393242
W "--- try context menu at student icon (245,240) ---"
$sx = 245; $sy = 235
$lp = [IntPtr]((($sy -shl 16) -bor ($sx -band 0xFFFF)))
[void][P3]::PostMessageW([IntPtr]393242, 0x007B, [IntPtr]393242, $lp)
Start-Sleep -Milliseconds 900
$list2 = New-Object System.Collections.ArrayList
[void][P3]::EnumWindows({
    param($h, $l)
    $sb = New-Object System.Text.StringBuilder 512
    [void][P3]::GetClassNameW($h, $sb, 512)
    $wpid = 0
    [void][P3]::GetWindowThreadProcessId($h, [ref]$wpid)
    if ($wpid -eq 11232 -and $sb.ToString() -eq '#32768' -and [P3]::IsWindowVisible($h)) {
        [void]$list2.Add(([P3]::D($h)))
    }
    return $true
}, [IntPtr]::Zero)
W "visible popups after: $($list2.Count)"
foreach ($x in $list2) { W ("  " + $x) }

# dump menu strings from popup if GetMenu works
foreach ($x in $list2) {
    $h = [IntPtr][int64]$x.Split('|')[0]
    $m = [P3]::GetMenu($h)
    W ("  menu handle for $($h.ToInt64()) = $($m.ToInt64())")
}
W "done"
