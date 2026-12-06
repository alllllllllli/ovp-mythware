$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\s1win.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
$env:TEMP = 'C:\Windows\Temp\cap'; $env:TMP = $env:TEMP
W ('TEMP=' + $env:TEMP)

try {
    Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class U {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr parent, EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr GetWindow(IntPtr h, uint cmd);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L; public int T; public int R; public int B; }
    public static string Info(IntPtr h) {
        uint pid; GetWindowThreadProcessId(h, out pid);
        StringBuilder t = new StringBuilder(512); GetWindowTextW(h, t, 512);
        StringBuilder c = new StringBuilder(256); GetClassNameW(h, c, 256);
        RECT r; GetWindowRect(h, out r);
        return string.Format("h=0x{0:X} pid={1} id={2} vis={3} rect={4},{5},{6},{7} class={8} title=[{9}]",
            h.ToInt64(), pid, GetDlgCtrlID(h), IsWindowVisible(h) ? 1 : 0, r.L, r.T, r.R - r.L, r.B - r.T, c.ToString(), t.ToString());
    }
    public static List<IntPtr> Top() {
        List<IntPtr> res = new List<IntPtr>();
        EnumWindows(delegate(IntPtr h, IntPtr l) { res.Add(h); return true; }, IntPtr.Zero);
        return res;
    }
    public static List<IntPtr> Kids(IntPtr p) {
        List<IntPtr> res = new List<IntPtr>();
        EnumChildWindows(p, delegate(IntPtr h, IntPtr l) { res.Add(h); return true; }, IntPtr.Zero);
        return res;
    }
}
"@ -ErrorAction Stop
    W 'user32 type ok'
} catch { W ('COMPILE ERR ' + $_.Exception.Message); }

if ('U' -as [type]) {
    $tops = [U]::Top()
    W ('top-level windows=' + $tops.Count)
    foreach ($h in $tops) {
        $info = [U]::Info($h)
        if ($info -match 'pid=4748') {
            W ('TOP ' + $info)
            foreach ($k in [U]::Kids($h)) { W ('    CHILD ' + [U]::Info($k)) }
        }
    }
    W '--- click phase ---'
    $clicked = $false
    foreach ($h in $tops) {
        $ti = [U]::Info($h)
        if ($ti -notmatch 'pid=4748') { continue }
        if ($ti -match 'rect=(\d+),(\d+),(\d+),(\d+)') {
            $w = [int]$matches[3]; $ht = [int]$matches[4]
            if ($w -gt 700 -or $ht -gt 400) { continue }
            foreach ($k in [U]::Kids($h)) {
                $ki = [U]::Info($k)
                W ('CAND ' + $ki)
                if ($ki -match 'class=Button' -and $ki -match 'title=\[确定\]') {
                    $r0 = [U]::SendMessageW($k, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)  # BM_CLICK
                    W ('BM_CLICK -> ' + $r0)
                    $clicked = $true
                }
            }
        }
    }
    W ('clicked=' + $clicked)
    Start-Sleep -Seconds 4
    W '--- after ---'
    foreach ($h in [U]::Top()) { $i2 = [U]::Info($h); if ($i2 -match 'pid=4748') { W ('TOP ' + $i2) } }
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction Stop
        $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
        $bmp.Save('C:\Windows\Temp\cap\now.png', [System.Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose(); $bmp.Dispose()
        W ('png=' + (Get-Item 'C:\Windows\Temp\cap\now.png').Length)
    } catch { W ('shot ERR ' + $_.Exception.Message) }
}
W 'done'
