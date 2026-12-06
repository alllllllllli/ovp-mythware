$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\reg.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class R {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public const uint LD=0x0002, LU=0x0004, RD=0x0008, RU=0x0010;
    public static void Move(int x,int y){ SetCursorPos(x,y); System.Threading.Thread.Sleep(180); }
    public static void Click(int x,int y){ Move(x,y); mouse_event(LD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(70); mouse_event(LU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(500); }
    public static void RClick(int x,int y){ Move(x,y); mouse_event(RD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(70); mouse_event(RU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(700); }
    public static List<string> All(uint pid) {
        var l = new List<string>();
        EnumWindows((h,p)=>{ uint q; GetWindowThreadProcessId(h, out q); if(q==pid){
            var c=new StringBuilder(256); GetClassNameW(h,c,256);
            var t=new StringBuilder(1024); GetWindowTextW(h,t,1024);
            RECT r; GetWindowRect(h,out r);
            l.Add(h.ToInt64()+"|"+c+"|"+t+"|vis="+IsWindowVisible(h)+"|rect="+r.L+","+r.T+","+r.R+","+r.B); }
            return true; }, IntPtr.Zero);
        return l;
    }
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

W "--- windows before ---"
foreach ($x in [R]::All(11232)) { W ("  " + $x) }

# open context menu on thumbnail
[R]::RClick(250, 300)
Start-Sleep -Milliseconds 500
# hover 学生注册(R) at y=399
[R]::Move(330, 399)
Start-Sleep -Milliseconds 1500
Shot 'r1_submenu.png'
# click 全选(A) - first item of submenu at approx (500, 416)
W "click 全选 at (500, 416)"
[R]::Click(500, 416)
Start-Sleep -Milliseconds 2500
Shot 'r2_after.png'

W "--- windows after ---"
foreach ($x in [R]::All(11232)) { W ("  " + $x) }
W "done"
