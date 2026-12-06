$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\anon.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"start $(Get-Date -Format o)" | Out-File $log -Encoding utf8
Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class AN {
    public delegate bool EnumProc(IntPtr hWnd, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumWindows(EnumProc cb, IntPtr lParam);
    [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
    [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    public const uint LD=0x0002, LU=0x0004;
    public static void Move(int x,int y){ SetCursorPos(x,y); System.Threading.Thread.Sleep(220); }
    public static void Click(int x,int y){ Move(x,y); mouse_event(LD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(80); mouse_event(LU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(1000); }
    public static string D(IntPtr h){ var c=new StringBuilder(256); GetClassNameW(h,c,256); var t=new StringBuilder(1024); GetWindowTextW(h,t,1024);
        RECT r; GetWindowRect(h,out r);
        return h.ToInt64()+"|cid="+GetDlgCtrlID(h)+"|"+c+"|"+t+"|vis="+IsWindowVisible(h)+"|rect="+r.L+","+r.T+","+r.R+","+r.B; }
    public static List<string> TopsPid(uint pid) { var l=new List<string>(); EnumWindows((h,p)=>{ uint q; GetWindowThreadProcessId(h,out q); if(q==pid) l.Add(D(h)); return true; }, IntPtr.Zero); return l; }
    public static List<string> Kids(IntPtr p){ var l=new List<string>(); EnumChildWindows(p,(h,x)=>{ l.Add(D(h)); return true; }, IntPtr.Zero); return l; }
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
[void][AN]::ShowWindow($main, 9)
[void][AN]::BringWindowToTop($main)
[void][AN]::SetForegroundWindow($main)
Start-Sleep -Milliseconds 800

# first re-open 签到信息 panel to take the final screenshot (evidence with panel + fake row)
W "open manage class dropdown"
[AN]::Click(1208, 188)
Start-Sleep -Milliseconds 500
W "click 签到信息 (1085,355)"
[AN]::Click(1085, 355)
Start-Sleep -Milliseconds 2500
Shot 'V3_final_evidence.png'
W "--- visible #32770 of pid 11232 ---"
foreach ($x in [AN]::TopsPid(11232)) { if ($x -match 'vis=True' -and $x -match '#32770') { W ("  " + $x) } }
W "done"
