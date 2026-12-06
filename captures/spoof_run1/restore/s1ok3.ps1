$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\s1ok3.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
$env:TEMP = 'C:\Windows\Temp\cap'; $env:TMP = $env:TEMP

try {
    Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class W3 {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L; public int T; public int R; public int B; }
    public static string Cls(IntPtr h) { StringBuilder c = new StringBuilder(256); GetClassNameW(h, c, 256); return c.ToString(); }
    public static int[] Rect(IntPtr h) { RECT r; GetWindowRect(h, out r); return new int[] { r.L, r.T, r.R - r.L, r.B - r.T }; }
    public static uint Pid(IntPtr h) { uint p; GetWindowThreadProcessId(h, out p); return p; }
    public static List<IntPtr> Top() { List<IntPtr> res = new List<IntPtr>(); EnumWindows(delegate(IntPtr h, IntPtr l) { res.Add(h); return true; }, IntPtr.Zero); return res; }
    public static List<IntPtr> Kids(IntPtr p) { List<IntPtr> res = new List<IntPtr>(); EnumChildWindows(p, delegate(IntPtr h, IntPtr l) { res.Add(h); return true; }, IntPtr.Zero); return res; }
}
"@ -ErrorAction Stop
    W 'compile ok'
} catch {
    W ('COMPILE ERR ' + $_.Exception.Message)
    W 'done'
    return
}

$dlg = [IntPtr]::Zero; $btn = [IntPtr]::Zero
foreach ($h in [W3]::Top()) {
    if ([W3]::Pid($h) -ne 4748) { continue }
    if (-not [W3]::IsWindowVisible($h)) { continue }
    if ([W3]::Cls($h) -ne '#32770') { continue }
    $r = [W3]::Rect($h)
    if ($r[2] -gt 700 -or $r[3] -gt 400) { continue }
    $dlg = $h
    foreach ($k in [W3]::Kids($h)) {
        if ([W3]::Cls($k) -eq 'Button' -and [W3]::GetDlgCtrlID($k) -eq 2) { $btn = $k }
    }
}
W ("dlg=0x{0:X} btn=0x{1:X} vis={2}" -f $dlg.ToInt64(), $btn.ToInt64(), [W3]::IsWindowVisible($dlg))
if ($dlg -eq [IntPtr]::Zero) { W 'no dialog'; W 'done'; return }

# step 1: legacy MSAA default action
try {
    Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes -ErrorAction Stop
    $AE = [System.Windows.Automation.AutomationElement]
    $el = $AE::FromHandle($dlg)
    W ('uia dlg name len=' + $el.Current.Name.Length)
    $okName = [string][char]0x786E + [string][char]0x5B9A
    $cond = New-Object System.Windows.Automation.PropertyCondition($AE::NameProperty, $okName)
    $found = $el.FindAll([System.Windows.Automation.TreeScope]::Descendants, $cond)
    W ('uia ok buttons=' + $found.Count)
    foreach ($b in $found) {
        try {
            $lp = $b.GetCurrentPattern([System.Windows.Automation.LegacyIAccessiblePattern]::Pattern)
            $lp.DoDefaultAction()
            W 'legacy DoDefaultAction sent'
        } catch { W ('legacy ERR ' + $_.Exception.Message) }
    }
} catch { W ('uia ERR ' + $_.Exception.Message) }
Start-Sleep -Seconds 3
W ('after legacy vis=' + [W3]::IsWindowVisible($dlg))

# step 2: WM_COMMAND id=2 to the dialog
if ([W3]::IsWindowVisible($dlg)) {
    [void][W3]::PostMessageW($dlg, 0x0111, [IntPtr]2, $btn)
    W 'posted WM_COMMAND'
    Start-Sleep -Seconds 2
    W ('after wmcommand vis=' + [W3]::IsWindowVisible($dlg))
}
# step 3: WM_CLOSE
if ([W3]::IsWindowVisible($dlg)) {
    [void][W3]::PostMessageW($dlg, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)
    W 'posted WM_CLOSE'
    Start-Sleep -Seconds 3
    W ('after wmclose vis=' + [W3]::IsWindowVisible($dlg))
}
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
