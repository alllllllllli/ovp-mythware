$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\s1ok.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
$env:TEMP = 'C:\Windows\Temp\cap'; $env:TMP = $env:TEMP

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class U2 {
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
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L; public int T; public int R; public int B; }
    public static string Title(IntPtr h) {
        StringBuilder t = new StringBuilder(512); GetWindowTextW(h, t, 512); return t.ToString();
    }
    public static string Cls(IntPtr h) {
        StringBuilder c = new StringBuilder(256); GetClassNameW(h, c, 256); return c.ToString();
    }
    public static int[] Rect(IntPtr h) {
        RECT r; GetWindowRect(h, out r); return new int[] { r.L, r.T, r.R - r.L, r.B - r.T };
    }
    public static uint Pid(IntPtr h) { uint p; GetWindowThreadProcessId(h, out p); return p; }
    public static string Cps(string s) {
        StringBuilder b = new StringBuilder();
        foreach (char c in s) { b.Append(((int)c).ToString("X4")); b.Append(","); }
        return b.ToString();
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
W 'u2 ok'

function DumpVisible($tag) {
    foreach ($h in [U2]::Top()) {
        if ([U2]::Pid($h) -ne 4748) { continue }
        if (-not [U2]::IsWindowVisible($h)) { continue }
        $r = [U2]::Rect($h)
        W ("$tag TOP h=0x{0:X} cls={1} rect={2},{3},{4},{5} cp={6}" -f $h.ToInt64(), [U2]::Cls($h), $r[0], $r[1], $r[2], $r[3], [U2]::Cps([U2]::Title($h)))
    }
}

DumpVisible 'BEFORE'
$clicked = $false
foreach ($h in [U2]::Top()) {
    if ([U2]::Pid($h) -ne 4748) { continue }
    if (-not [U2]::IsWindowVisible($h)) { continue }
    if ([U2]::Cls($h) -ne '#32770') { continue }
    $r = [U2]::Rect($h)
    if ($r[2] -gt 700 -or $r[3] -gt 400) { continue }
    foreach ($k in [U2]::Kids($h)) {
        $id = [U2]::GetDlgCtrlID($k)
        $cls = [U2]::Cls($k)
        if ($cls -eq 'Button' -and $id -eq 2 -and [U2]::IsWindowVisible($k)) {
            W ("CAND dlg=0x{0:X} btn=0x{1:X} id={2} cp={3}" -f $h.ToInt64(), $k.ToInt64(), $id, [U2]::Cps([U2]::Title($k)))
            $ret = [U2]::SendMessageW($k, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero)
            W ('BM_CLICK ret=' + $ret)
            $clicked = $true
        }
    }
}
W ('clicked=' + $clicked)
Start-Sleep -Seconds 4
DumpVisible 'AFTER'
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
W 'done'
