$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\end2.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class E2 {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
    [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte sc, uint f, UIntPtr e);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public const uint LD=0x0002, LU=0x0004;
    public static void Move(int x,int y){ SetCursorPos(x,y); System.Threading.Thread.Sleep(220); }
    public static void Click(int x,int y){ Move(x,y); mouse_event(LD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(80); mouse_event(LU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(1100); }
    public static void Esc(){ keybd_event(0x1B,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(60); keybd_event(0x1B,0,2,UIntPtr.Zero); System.Threading.Thread.Sleep(500); }
    public static string D(IntPtr h){ var c=new StringBuilder(256); GetClassNameW(h,c,256); var t=new StringBuilder(1024); GetWindowTextW(h,t,1024);
        RECT r; GetWindowRect(h,out r);
        return h.ToInt64()+"|"+c+"|"+t+"|vis="+IsWindowVisible(h)+"|rect="+r.L+","+r.T+","+r.R+","+r.B; }
    public static List<string> TopsPid(uint pid) { var l=new List<string>(); EnumWindows((h,p)=>{ uint q; GetWindowThreadProcessId(h,out q); if(q==pid) l.Add(D(h)); return true; }, IntPtr.Zero); return l; }
}
"@ -ErrorAction Stop
W "type ok"
function Shot($n) {
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
        $bmp.Save("C:\Windows\Temp\cap\$n", [System.Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose(); $bmp.Dispose(); W "shot $n"
    } catch { W "SCRERR $($_.Exception.Message)" }
}
$main = [IntPtr]394236
[void][E2]::ShowWindow($main, 9)
[void][E2]::ShowWindow($main, 5)
[void][E2]::BringWindowToTop($main)
for ($i=0; $i -lt 5; $i++) {
    [void][E2]::SetForegroundWindow($main)
    Start-Sleep -Milliseconds 400
}
Start-Sleep -Milliseconds 900
W ("fg=" + [E2]::GetForegroundWindow().ToInt64() + " main=394236")
Shot 'E0_front.png'
W "--- visible windows of 11232 ---"
foreach ($x in [E2]::TopsPid(11232)) { if ($x -match 'vis=True') { W ("  " + $x) } }
W "done"
