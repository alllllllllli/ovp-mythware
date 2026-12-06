$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\sub.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class K2 {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr SetActiveWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr SetFocus(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }

    public static List<IntPtr> Popups(uint pid) {
        var l = new List<IntPtr>();
        EnumWindows((h, p) => {
            uint q; GetWindowThreadProcessId(h, out q);
            if (q == pid) {
                var c = new StringBuilder(256); GetClassNameW(h, c, 256);
                if (c.ToString() == "#32768" && IsWindowVisible(h)) l.Add(h);
            }
            return true;
        }, IntPtr.Zero);
        return l;
    }
    public static string Desc(IntPtr h) {
        var c = new StringBuilder(256); GetClassNameW(h, c, 256);
        RECT r; GetWindowRect(h, out r);
        return h.ToInt64() + "|" + c + "|rect=" + r.L + "," + r.T + "," + r.R + "," + r.B;
    }
}
"@ -ErrorAction Stop
W "type ok"

$main = [IntPtr]394236
[void][K2]::ShowWindow($main, 9)
[void][K2]::ShowWindow($main, 5)
[void][K2]::SetForegroundWindow($main)
Start-Sleep -Milliseconds 600

function Shot($name) {
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
        $bmp.Save("C:\Windows\Temp\cap\$name", [System.Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose(); $bmp.Dispose()
        W "shot $name = $((Get-Item "C:\Windows\Temp\cap\$name").Length)"
    } catch { W "SCRERR $($_.Exception.Message)" }
}

function PostKey([IntPtr]$h, [int]$vk) {
    [void][K2]::PostMessageW($h, 0x0100, [IntPtr]$vk, [IntPtr]0x00010001)
    Start-Sleep -Milliseconds 80
    [void][K2]::PostMessageW($h, 0x0101, [IntPtr]$vk, [IntPtr]0xC0010001)
}

# open root context menu
$sx = 240; $sy = 300
$lp = [IntPtr]((($sy -shl 16) -bor ($sx -band 0xFFFF)))
[void][K2]::PostMessageW([IntPtr]132088, 0x007B, [IntPtr]132088, $lp)
Start-Sleep -Milliseconds 900
$pops = [K2]::Popups(11232)
W "root popups: $($pops.Count)"
foreach ($p in $pops) { W ("  " + [K2]::Desc($p)) }
Shot 'sub_menu0.png'

if ($pops.Count -gt 0) {
    $pop = $pops[0]
    W "sending 'R' (VK 0x52) to $($pop.ToInt64())"
    PostKey $pop 0x52
    Start-Sleep -Milliseconds 1200
    Shot 'sub_menu1.png'
    $pops2 = [K2]::Popups(11232)
    W "after R popups: $($pops2.Count)"
    foreach ($p in $pops2) { W ("  " + [K2]::Desc($p)) }
}
W "done"
