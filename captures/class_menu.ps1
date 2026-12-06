$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\cls.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class Z {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hh, bool rep);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public const uint LD=0x0002, LU=0x0004, RD=0x0008, RU=0x0010;
    public static void Move(int x,int y){ SetCursorPos(x,y); System.Threading.Thread.Sleep(200); }
    public static void Click(int x,int y){ Move(x,y); mouse_event(LD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(80); mouse_event(LU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(600); }
    public static void RClick(int x,int y){ Move(x,y); mouse_event(RD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(80); mouse_event(RU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(900); }
    public static List<string> Popups(uint pid) {
        var l = new List<string>();
        EnumWindows((h,p)=>{ uint q; GetWindowThreadProcessId(h,out q); if(q==pid && IsWindowVisible(h)){
            var c=new StringBuilder(256); GetClassNameW(h,c,256);
            if(c.ToString()=="#32768"||c.ToString()=="#32770"){ RECT r; GetWindowRect(h,out r);
              var t=new StringBuilder(512); GetWindowTextW(h,t,512);
              l.Add(h.ToInt64()+"|"+c+"|"+t+"|rect="+r.L+","+r.T+","+r.R+","+r.B); } }
            return true; }, IntPtr.Zero);
        return l;
    }
}
"@ -ErrorAction Stop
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
[void][Z]::ShowWindow($main, 9)
[void][Z]::MoveWindow($main, 0, 0, 1280, 760, $true)
[void][Z]::BringWindowToTop($main)
[void][Z]::SetForegroundWindow($main)
Start-Sleep -Milliseconds 900
Shot 'c0.png'

# right click class root "所有成员" area ~ (130,133)
W "right-click class root (130,133)"
[Z]::RClick(130, 133)
Start-Sleep -Milliseconds 700
Shot 'c1_menu.png'
W "popups: $(([Z]::Popups(11232)) -join ' ; ')"
W "done"
