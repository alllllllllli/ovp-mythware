$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\mg.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class MG {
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
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public const uint LD=0x0002, LU=0x0004, RD=0x0008, RU=0x0010;
    public static void Move(int x,int y){ SetCursorPos(x,y); System.Threading.Thread.Sleep(220); }
    public static void Click(int x,int y){ Move(x,y); mouse_event(LD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(80); mouse_event(LU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(700); }
    public static void RClick(int x,int y){ Move(x,y); mouse_event(RD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(80); mouse_event(RU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(800); }
    public static void Esc(){ keybd_event(0x1B,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(50); keybd_event(0x1B,0,2,UIntPtr.Zero); System.Threading.Thread.Sleep(300); }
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
[void][MG]::SetForegroundWindow([IntPtr]394236)
Start-Sleep -Milliseconds 600
W "click 管理班级 dropdown (1208,188)"
[MG]::Click(1208, 188)
Start-Sleep -Milliseconds 900
Shot 'M1_manage_class.png'
W "popups: $(([MG]::Popups(11232)) -join ' ; ')"
[MG]::Esc
Start-Sleep -Milliseconds 400
W "right-click class tree 所有成员 (100,133)"
[MG]::RClick(100, 133)
Start-Sleep -Milliseconds 900
Shot 'M2_class_tree_menu.png'
W "popups: $(([MG]::Popups(11232)) -join ' ; ')"
[MG]::Esc
W "done"
