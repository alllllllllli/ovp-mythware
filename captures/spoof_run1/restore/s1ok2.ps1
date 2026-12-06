$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\s1ok2.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
$env:TEMP = 'C:\Windows\Temp\cap'; $env:TMP = $env:TEMP
$OK = [string][char]0x786E + [string][char]0x5B9A

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class U3 {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsHungAppWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageTimeoutW(IntPtr h, uint msg, IntPtr wp, IntPtr lp, uint flags, uint timeout, out IntPtr res);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L; public int T; public int R; public int B; }
    public static string Title(IntPtr h) { StringBuilder t = new StringBuilder(512); GetWindowTextW(h, t, 512); return t.ToString(); }
    public static string Cls(IntPtr h) { StringBuilder c = new StringBuilder(256); GetClassNameW(h, c, 256); return c.ToString(); }
    public static int[] Rect(IntPtr h) { RECT r; GetWindowRect(h, out r); return new int[] { r.L, r.T, r.R - r.L, r.B - r.T }; }
    public static uint Pid(IntPtr h) { uint p; GetWindowThreadProcessId(h, out p); return p; }
    public static bool Probe(IntPtr h, out int ok) { IntPtr res; bool r = SendMessageTimeoutW(h, 0, IntPtr.Zero, IntPtr.Zero, 2, 1500, out res); ok = r ? 1 : 0; return r; }
    public static List<IntPtr> Top() { List<IntPtr> res = new List<IntPtr>(); EnumWindows(delegate(IntPtr h, IntPtr l) { res.Add(h); return true; }, IntPtr.Zero); return res; }
    public static List<IntPtr> Kids(IntPtr p) { List<IntPtr> res = new List<IntPtr>(); EnumChildWindows(p, delegate(IntPtr h, IntPtr l) { res.Add(h); return true; }, IntPtr.Zero); return res; }
}
"@ -ErrorAction Stop
W 'u3 ok'

$dlg = [IntPtr]::Zero
$btn = [IntPtr]::Zero
foreach ($h in [U3]::Top()) {
    if ([U3]::Pid($h) -ne 4748) { continue }
    if (-not [U3]::IsWindowVisible($h)) { continue }
    if ([U3]::Cls($h) -ne '#32770') { continue }
    $r = [U3]::Rect($h)
    if ($r[2] -gt 700 -or $r[3] -gt 400) { continue }
    $dlg = $h
    foreach ($k in [U3]::Kids($h)) {
        if ([U3]::Cls($k) -eq 'Button' -and [U3]::GetDlgCtrlID($k) -eq 2) { $btn = $k }
    }
}
W ("dlg=0x{0:X} btn=0x{1:X}" -f $dlg.ToInt64(), $btn.ToInt64())
if ($dlg -ne [IntPtr]::Zero) {
    $probeOk = 0
    [void][U3]::Probe($dlg, [ref]$probeOk)
    W ('dlg SendMessageTimeout WM_NULL ok=' + $probeOk)
    W ('dlg IsHungAppWindow=' + [U3]::IsHungAppWindow($dlg))
    foreach ($h in [U3]::Top()) {
        if ([U3]::Pid($h) -eq 4748 -and [U3]::IsWindowVisible($h) -and [U3]::Rect($h)[2] -gt 1000) {
            $p2 = 0; [void][U3]::Probe($h, [ref]$p2)
            W ("main=0x{0:X} probe={1} hung={2}" -f $h.ToInt64(), $p2, [U3]::IsHungAppWindow($h))
        }
    }
}
# 1) UIA invoke
try {
    Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes -ErrorAction Stop
    $AE = [System.Windows.Automation.AutomationElement]
    $cond = New-Object System.Windows.Automation.PropertyCondition($AE::NameProperty, $OK)
    $found = $AE::RootElement.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)
    W ('uia buttons=' + $found.Count)
    foreach ($b in $found) {
        try {
            $ip = $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
            $ip.Invoke()
            W 'uia invoked'
        } catch { W ('uia invoke ERR ' + $_.Exception.Message) }
    }
} catch { W ('uia ERR ' + $_.Exception.Message) }
Start-Sleep -Seconds 3
W ('after-uia dlg visible=' + [U3]::IsWindowVisible($dlg))
# 2) WM_COMMAND with BN_CLICKED to dialog
if ($btn -ne [IntPtr]::Zero) { [void][U3]::PostMessageW($dlg, 0x0111, [IntPtr]2, $btn); W 'posted WM_COMMAND id=2' }
Start-Sleep -Seconds 2
W ('after-wmcommand dlg visible=' + [U3]::IsWindowVisible($dlg))
# 3) WM_CLOSE
[void][U3]::PostMessageW($dlg, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
W 'posted WM_CLOSE'
Start-Sleep -Seconds 3
W ('after-wmclose dlg visible=' + [U3]::IsWindowVisible($dlg))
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
