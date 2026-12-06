# 在 session 1 内：枚举 TeacherMain 全部窗口，若有「签到」窗口就截图（只读，不点击）
$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\si.log'
"=== si $(Get-Date -Format o) session=$((Get-Process -Id $PID).SessionId) ===" | Out-File $log -Encoding utf8
function W($m) { $m | Out-File $log -Append -Encoding utf8 }

Add-Type -TypeDefinition @"
using System;using System.Text;using System.Collections.Generic;using System.Runtime.InteropServices;
public static class SI{
 public delegate bool E(IntPtr h,IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumWindows(E cb,IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, E cb, IntPtr l);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
 [StructLayout(LayoutKind.Sequential)] public struct RECT{public int L,T,R,B;}
 public static List<string> All(uint pid){var l=new List<string>();EnumWindows((h,p)=>{uint q;GetWindowThreadProcessId(h,out q);if(q==pid){
  var c=new StringBuilder(256);GetClassNameW(h,c,256);
  var t=new StringBuilder(512);GetWindowTextW(h,t,512);
  RECT r;GetWindowRect(h,out r);
  l.Add("h="+h.ToInt64()+"|vis="+(IsWindowVisible(h)?"T":"F")+"|cls="+c+"|txt="+t+"|rect="+r.L+","+r.T+","+r.R+","+r.B);}
  return true;},IntPtr.Zero);return l;}
 public static List<string> Kids(IntPtr parent){var l=new List<string>();EnumChildWindows(parent,(h,p)=>{
   var c=new StringBuilder(256);GetClassNameW(h,c,256);
   var t=new StringBuilder(512);GetWindowTextW(h,t,512);
   RECT r;GetWindowRect(h,out r);
   l.Add("h="+h.ToInt64()+"|cls="+c+"|txt="+t+"|vis="+(IsWindowVisible(h)?"T":"F")+"|rect="+r.L+","+r.T+","+r.R+","+r.B);
   return true;},IntPtr.Zero);return l;}
}
"@ -ErrorAction Stop
W "type ok"

$p = Get-Process TeacherMain -ErrorAction SilentlyContinue
if (-not $p) { W "NOT RUNNING"; Get-Content $log -Raw; exit }
W ("pid=" + $p.Id)

$all = [SI]::All([uint32]$p.Id)
W ("顶层窗口数=" + $all.Count)
foreach ($x in $all) { W ("  " + $x) }

# 找签到窗口
$signHwnd = $null
foreach ($x in $all) {
    $parts = $x -split '\|'
    if ($parts.Length -ge 4) {
        $txt = $parts[3] -replace '^txt=', ''
        if ($txt -match '签到') { $signHwnd = ($parts[0] -replace '^h=', ''); W ("SIGNIN WINDOW: " + $x) }
    }
}

# 把它所有子控件列出来（列表控件里就是签到记录）
if ($signHwnd) {
    W "--- 签到窗口子控件 ---"
    foreach ($c in [SI]::Kids([IntPtr][int64]$signHwnd)) { W ("   " + $c) }
}

# 截图
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\si_screen.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W "screenshot ok"
} catch { W ("SCRERR " + $_.Exception.Message) }

W "done"
Get-Content $log -Raw
