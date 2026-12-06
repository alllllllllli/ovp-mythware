<#
.SYNOPSIS
    在交互式会话里跑：枚举可见顶层窗口（标题/类名/矩形）+ 全屏截图。
    只读操作；由 RunInSession.ps1 投到 session 1 里执行，结果写文件。
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File shot.ps1 -Tag stu -OutDir C:\Windows\Temp\cap
#>
[CmdletBinding()]
param(
    [string]$Tag = 'shot',
    [string]$OutDir = 'C:\Windows\Temp\cap'
)

$ErrorActionPreference = 'Continue'
$null = New-Item -ItemType Directory -Force -Path $OutDir
$logPath = Join-Path $OutDir ("{0}.log" -f $Tag)
$pngPath = Join-Path $OutDir ("{0}.png" -f $Tag)

function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File -LiteralPath $logPath -Append -Encoding utf8 }

"start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId) tag=$Tag" |
    Out-File -LiteralPath $logPath -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class SW {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public static List<string> Top() {
        var l = new List<string>();
        EnumWindows((h, p) => {
            if (IsWindowVisible(h)) {
                var c = new StringBuilder(256); GetClassNameW(h, c, 256);
                var t = new StringBuilder(1024); GetWindowTextW(h, t, 1024);
                uint pid; GetWindowThreadProcessId(h, out pid);
                RECT r; GetWindowRect(h, out r);
                if ((r.R - r.L) > 40 && (r.B - r.T) > 20)
                    l.Add(pid + "|" + c + "|" + t + "|" + r.L + "," + r.T + "," + (r.R - r.L) + "x" + (r.B - r.T));
            }
            return true;
        }, IntPtr.Zero);
        return l;
    }
}
"@ -ErrorAction SilentlyContinue

W ("exe=" + (Get-Process -Id $PID).Path)
foreach ($p in @('StudentMain', 'TeacherMain')) {
    $pr = Get-Process -Name $p -ErrorAction SilentlyContinue
    if ($pr) { foreach ($x in $pr) { W ("proc {0} pid={1} session={2} title='{3}'" -f $p, $x.Id, $x.SessionId, $x.MainWindowTitle) } }
    else { W ("proc {0} NOT RUNNING" -f $p) }
}
foreach ($w in [SW]::Top()) { W ("WIN " + $w) }

try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save($pngPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W ("png=" + $pngPath + " bytes=" + (Get-Item -LiteralPath $pngPath).Length)
} catch { W ("SCRERR " + $_.Exception.Message) }
W 'done'
