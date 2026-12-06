$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\s1login.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
$env:TEMP = 'C:\Windows\Temp\cap'; $env:TMP = $env:TEMP

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class W4 {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr h, uint msg, IntPtr wp, IntPtr lp);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowW(string cls, string title);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L; public int T; public int R; public int B; }
    public static string Title(IntPtr h) { StringBuilder t = new StringBuilder(512); GetWindowTextW(h, t, 512); return t.ToString(); }
    public static string Cls(IntPtr h) { StringBuilder c = new StringBuilder(256); GetClassNameW(h, c, 256); return c.ToString(); }
    public static int[] Rect(IntPtr h) { RECT r; GetWindowRect(h, out r); return new int[] { r.L, r.T, r.R - r.L, r.B - r.T }; }
    public static uint Pid(IntPtr h) { uint p; GetWindowThreadProcessId(h, out p); return p; }
    public static string Cps(string s) { StringBuilder b = new StringBuilder(); foreach (char c in s) { b.Append(((int)c).ToString("X4")); b.Append(","); } return b.ToString(); }
    public static List<IntPtr> Top() { List<IntPtr> res = new List<IntPtr>(); EnumWindows(delegate(IntPtr h, IntPtr l) { res.Add(h); return true; }, IntPtr.Zero); return res; }
    public static List<IntPtr> Kids(IntPtr p) { List<IntPtr> res = new List<IntPtr>(); EnumChildWindows(p, delegate(IntPtr h, IntPtr l) { res.Add(h); return true; }, IntPtr.Zero); return res; }
}
"@ -ErrorAction Stop
W 'compile ok'

$exe = (Get-ChildItem 'C:\Program Files (x86)\Mythware' -Recurse -Filter 'TeacherMain.exe' -ErrorAction SilentlyContinue | Select-Object -First 1)
if (-not $exe) { W 'EXE NOT FOUND'; W 'done'; return }
W ('exe=' + $exe.FullName + ' len=' + $exe.Length)
$dir = $exe.DirectoryName
W ('wd=' + $dir)

$p = Start-Process -FilePath $exe.FullName -WorkingDirectory $dir -PassThru
W ('started pid=' + $p.Id)

$dlg = [IntPtr]::Zero
$want = [string][char]0x7CFB + [string][char]0x7EDF + [string][char]0x767B + [string][char]0x5F55
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    foreach ($h in [W4]::Top()) {
        if ([W4]::Cls($h) -ne '#32770') { continue }
        if (-not [W4]::IsWindowVisible($h)) { continue }
        if ([W4]::Title($h) -eq $want) { $dlg = $h; break }
    }
    if ($dlg -ne [IntPtr]::Zero) { break }
}
W ("login dlg=0x{0:X} after {1}s" -f $dlg.ToInt64(), $i)
if ($dlg -eq [IntPtr]::Zero) {
    foreach ($h in [W4]::Top()) { if ([W4]::Pid($h) -eq $p.Id) { W ("wnd cls={0} cp={1}" -f [W4]::Cls($h), [W4]::Cps([W4]::Title($h))) } }
    W 'no login dialog'; W 'done'; return
}

$loginBtn = [IntPtr]::Zero
$loginId = 0
foreach ($k in [W4]::Kids($dlg)) {
    $cls = [W4]::Cls($k)
    $id = [W4]::GetDlgCtrlID($k)
    $t = [W4]::Title($k)
    W ("child cls={0} id={1} vis={2} len={3} cp={4}" -f $cls, $id, [W4]::IsWindowVisible($k), $t.Length, [W4]::Cps($t))
    if ($cls -eq 'Button' -and [W4]::IsWindowVisible($k) -and $id -eq 1) { $loginBtn = $k; $loginId = $id }
}
W ("loginbtn=0x{0:X} id={1}" -f $loginBtn.ToInt64(), $loginId)
if ($loginBtn -ne [IntPtr]::Zero) {
    [void][W4]::PostMessageW($dlg, 0x0111, [IntPtr]$loginId, $loginBtn)
    W 'posted WM_COMMAND to login dialog'
} else { W 'LOGIN BUTTON NOT FOUND' }
Start-Sleep -Seconds 4

# handle the optional "last roll call not stopped" confirm: click the No button (id=7)
$any = $false
foreach ($h in [W4]::Top()) {
    if ([W4]::Pid($h) -ne $p.Id) { continue }
    if (-not [W4]::IsWindowVisible($h)) { continue }
    if ([W4]::Cls($h) -ne '#32770') { continue }
    $r = [W4]::Rect($h)
    if ($r[2] -gt 700) { continue }
    W ("confirm? 0x{0:X} rect={1},{2},{3},{4} cp={5}" -f $h.ToInt64(), $r[0], $r[1], $r[2], $r[3], [W4]::Cps([W4]::Title($h)))
    foreach ($k in [W4]::Kids($h)) {
        if ([W4]::Cls($k) -eq 'Button' -and [W4]::IsWindowVisible($k)) {
            $id = [W4]::GetDlgCtrlID($k)
            W ("  btn id={0} cp={1}" -f $id, [W4]::Cps([W4]::Title($k)))
            if ($id -eq 7) { [void][W4]::PostMessageW($h, 0x0111, [IntPtr]$id, $k); W '  posted WM_COMMAND 7 (No)'; $any = $true }
        }
    }
}
W ('confirmHandled=' + $any)
Start-Sleep -Seconds 5
W '--- windows after ---'
foreach ($h in [W4]::Top()) {
    if ([W4]::Pid($h) -ne $p.Id) { continue }
    if (-not [W4]::IsWindowVisible($h)) { continue }
    $r = [W4]::Rect($h)
    W ("WND 0x{0:X} cls={1} rect={2},{3},{4},{5} cp={6}" -f $h.ToInt64(), [W4]::Cls($h), $r[0], $r[1], $r[2], $r[3], [W4]::Cps([W4]::Title($h)))
}
W '--- ports ---'
Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in 4705, 5512 } | ForEach-Object { W ("udp {0}:{1} pid={2}" -f $_.LocalAddress, $_.LocalPort, $_.OwningProcess) }
Get-NetTCPConnection -LocalPort 4806 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { W ("tcp {0}:{1} pid={2}" -f $_.LocalAddress, $_.LocalPort, $_.OwningProcess) }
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
