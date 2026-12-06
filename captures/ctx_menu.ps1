$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\ctx.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class Ctx {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern IntPtr GetMenu(IntPtr h);
    [DllImport("user32.dll")] public static extern int GetMenuItemCount(IntPtr h);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetMenuStringW(IntPtr h, uint i, StringBuilder s, int n, uint f);
    [DllImport("user32.dll")] public static extern uint GetMenuItemID(IntPtr h, int i);
    [DllImport("user32.dll")] public static extern IntPtr GetSubMenu(IntPtr h, int p);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);

    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }

    public static string D(IntPtr h) {
        var t = new StringBuilder(512); GetWindowTextW(h, t, 512);
        var c = new StringBuilder(256); GetClassNameW(h, c, 256);
        RECT r; GetWindowRect(h, out r);
        return h.ToInt64() + "|" + c + "|" + t + "|vis=" + IsWindowVisible(h) + "|rect=" + r.L + "," + r.T + "," + r.R + "," + r.B;
    }

    public static List<string> Popups(uint pid) {
        var l = new List<string>();
        EnumWindows((h, p) => {
            uint q; GetWindowThreadProcessId(h, out q);
            if (q == pid) {
                var c = new StringBuilder(256); GetClassNameW(h, c, 256);
                if (c.ToString() == "#32768") l.Add(D(h));
            }
            return true;
        }, IntPtr.Zero);
        return l;
    }

    public static List<string> MenuOf(IntPtr h) {
        var l = new List<string>();
        IntPtr m = GetMenu(h);
        if (m == IntPtr.Zero) { l.Add("NO_MENU"); return l; }
        int n = GetMenuItemCount(m);
        for (int i = 0; i < n; i++) {
            var sb = new StringBuilder(512);
            GetMenuStringW(m, (uint)i, sb, 512, 0x400);
            l.Add("  [" + i + "] id=" + GetMenuItemID(m, i) + " text=[" + sb + "]");
        }
        return l;
    }
}
"@ -ErrorAction Stop
W "type ok"

# bring main window up
$main = [IntPtr]394236
[void][Ctx]::ShowWindow($main, 9)
[void][Ctx]::ShowWindow($main, 5)
[void][Ctx]::SetForegroundWindow($main)
Start-Sleep -Milliseconds 600

W "--- children of ELC Monitor View (132088) ---"
[void][Ctx]::EnumChildWindows([IntPtr]132088, {
    param($h, $l)
    W ("    " + [Ctx]::D($h)); return $true
}, [IntPtr]::Zero)

# screen coords of first thumbnail center approx (240, 300)
$sx = 240; $sy = 300
$lp = [IntPtr](($sy -shl 16) -bor ($sx -band 0xFFFF))
W "posting WM_CONTEXTMENU to 132088 at $sx,$sy"
[void][Ctx]::PostMessageW([IntPtr]132088, 0x007B, [IntPtr]132088, $lp)
Start-Sleep -Milliseconds 900

W "--- popup windows ---"
$pops = [Ctx]::Popups(11232)
if ($pops.Count -eq 0) { W "  NO POPUP" }
foreach ($p in $pops) {
    W ("  " + $p)
    $hStr = $p.Split('|')[0]
    $h = [IntPtr][int64]$hStr
    foreach ($mi in [Ctx]::MenuOf($h)) { W ("      " + $mi) }
}

# screenshot with menu open
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\ctx_menu.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W ("png=" + (Get-Item 'C:\Windows\Temp\cap\ctx_menu.png').Length)
} catch { W "SCRERR $($_.Exception.Message)" }

# dismiss
foreach ($p in $pops) {
    $hStr = $p.Split('|')[0]
    [void][Ctx]::PostMessageW([IntPtr][int64]$hStr, 0x0100, [IntPtr]0x1B, [IntPtr]0)  # WM_KEYDOWN ESC
}
W "done"
