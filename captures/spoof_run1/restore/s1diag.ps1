$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\s1diag.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start pid=$PID" | Out-File $log -Encoding UTF8
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction Stop
    W 'assemblies ok'
    $me = Get-Process -Id $PID
    W ("user=" + [Environment]::UserName + " sess=" + $me.SessionId + " procname=" + $me.ProcessName)
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    W ("vscreen=" + $b.Width + "x" + $b.Height + " @" + $b.X + "," + $b.Y)
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\now.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W ("png=" + (Get-Item 'C:\Windows\Temp\cap\now.png').Length)
} catch {
    W ("CAPTURE ERR: " + $_.Exception.ToString())
}
try {
    Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class Win {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L; public int T; public int R; public int B; }
    public static List<string> All() {
        List<string> res = new List<string>();
        EnumWindows(delegate(IntPtr h, IntPtr l) {
            uint pid; GetWindowThreadProcessId(h, out pid);
            StringBuilder t = new StringBuilder(512); GetWindowTextW(h, t, 512);
            StringBuilder c = new StringBuilder(256); GetClassNameW(h, c, 256);
            RECT r; GetWindowRect(h, out r);
            res.Add(string.Format("h=0x{0:X} pid={1} vis={2} icon={3} rect={4},{5},{6},{7} class={8} title={9}",
                h.ToInt64(), pid, IsWindowVisible(h) ? 1 : 0, IsIconic(h) ? 1 : 0, r.L, r.T, r.R, r.B, c.ToString(), t.ToString()));
            return true;
        }, IntPtr.Zero);
        return res;
    }
}
"@ -ErrorAction Stop
    W 'win type ok'
    [Win]::All() | ForEach-Object { W ('WND ' + $_) }
} catch {
    W ('WINDOW ERR: ' + $_.Exception.ToString())
}
W 'done'
