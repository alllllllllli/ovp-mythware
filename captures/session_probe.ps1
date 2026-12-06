$ErrorActionPreference = 'Continue'
$out = 'C:\Windows\Temp\cap\probe.txt'
$png = 'C:\Windows\Temp\cap\session1.png'
"probe start $(Get-Date -Format o) pid=$PID session=$((Get-Process -Id $PID).SessionId) user=$env:USERNAME" | Out-File $out -Encoding utf8

# 1) screenshot
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    "screen=$($b.X),$($b.Y) $($b.Width)x$($b.Height)" | Out-File $out -Append -Encoding utf8
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save($png, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    "png=$((Get-Item $png).Length)" | Out-File $out -Append -Encoding utf8
} catch {
    "SCRERR $($_.Exception.Message)" | Out-File $out -Append -Encoding utf8
}

# 2) top-level windows
try {
    Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class WinEnum {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr hWnd, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr hWnd, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hWnd, out RECT r);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public static List<string> List() {
        var res = new List<string>();
        EnumWindows((h, l) => {
            var sb = new StringBuilder(512); GetWindowTextW(h, sb, 512);
            var cn = new StringBuilder(256); GetClassNameW(h, cn, 256);
            uint pid; GetWindowThreadProcessId(h, out pid);
            RECT r; GetWindowRect(h, out r);
            res.Add(string.Format("{0}|pid={1}|vis={2}|class={3}|title={4}|rect={5},{6},{7},{8}",
                h.ToInt64(), pid, IsWindowVisible(h), cn, sb, r.L, r.T, r.R, r.B));
            return true;
        }, IntPtr.Zero);
        return res;
    }
}
"@
    "--- windows ---" | Out-File $out -Append -Encoding utf8
    [WinEnum]::List() | Out-File $out -Append -Encoding utf8
} catch {
    "WINERR $($_.Exception.Message)" | Out-File $out -Append -Encoding utf8
}

# 3) UIA tree for TeacherMain (pid 11232)
try {
    Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
    $pidT = 11232
    $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $pidT)
    $wins = [System.Windows.Automation.AutomationElement]::RootElement.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)
    "--- uia windows: $($wins.Count) ---" | Out-File $out -Append -Encoding utf8
    foreach ($w in $wins) {
        $r = $w.Current.BoundingRectangle
        "WIN name='$($w.Current.Name)' class='$($w.Current.ClassName)' rect=$([int]$r.X),$([int]$r.Y),$([int]$r.Width)x$([int]$r.Height) offscreen=$($w.Current.IsOffscreen)" | Out-File $out -Append -Encoding utf8
        $all = $w.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
        "  descendants=$($all.Count)" | Out-File $out -Append -Encoding utf8
        $i = 0
        foreach ($e in $all) {
            $i++
            if ($i -gt 400) { break }
            $c = $e.Current
            $ct = ''
            try { $ct = $c.ControlType.ProgrammaticName } catch {}
            "  [$i] type=$ct name='$($c.Name)' auto='$($c.AutomationId)' class='$($c.ClassName)' enabled=$($c.IsEnabled) offscreen=$($c.IsOffscreen) rect=$([int]$c.BoundingRectangle.X),$([int]$c.BoundingRectangle.Y),$([int]$c.BoundingRectangle.Width)x$([int]$c.BoundingRectangle.Height)" | Out-File $out -Append -Encoding utf8
        }
    }
} catch {
    "UIAERR $($_.Exception.Message)" | Out-File $out -Append -Encoding utf8
}

"probe end $(Get-Date -Format o)" | Out-File $out -Append -Encoding utf8
