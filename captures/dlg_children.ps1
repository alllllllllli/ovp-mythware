# 在 session 1 内：找到 TeacherMain 的「系统登录」对话框，枚举子控件 + 截图
$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\dlg.log'
"=== dlg $(Get-Date -Format o) session=$((Get-Process -Id $PID).SessionId) ===" | Out-File $log -Encoding utf8
function W($m) { $m | Out-File $log -Append -Encoding utf8 }

Add-Type -TypeDefinition @"
using System;using System.Text;using System.Collections.Generic;using System.Runtime.InteropServices;
public static class D{
 public delegate bool E(IntPtr h,IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumWindows(E cb,IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, E cb, IntPtr l);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern bool IsWindowEnabled(IntPtr h);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
 [StructLayout(LayoutKind.Sequential)] public struct RECT{public int L,T,R,B;}

 public static List<string> Top(uint pid){
   var l=new List<string>();
   EnumWindows((h,p)=>{uint q;GetWindowThreadProcessId(h,out q);if(q==pid){
     var c=new StringBuilder(256);GetClassNameW(h,c,256);
     var t=new StringBuilder(512);GetWindowTextW(h,t,512);
     RECT r;GetWindowRect(h,out r);
     if(IsWindowVisible(h)) l.Add(h.ToInt64()+"|"+c+"|"+t+"|"+r.L+","+r.T+","+r.R+","+r.B);}
     return true;},IntPtr.Zero);
   return l;}

 public static List<string> Kids(IntPtr parent){
   var l=new List<string>();
   EnumChildWindows(parent,(h,p)=>{
     var c=new StringBuilder(256);GetClassNameW(h,c,256);
     var t=new StringBuilder(512);GetWindowTextW(h,t,512);
     RECT r;GetWindowRect(h,out r);
     l.Add("h="+h.ToInt64()+" cls="+c+" txt="+t+" vis="+(IsWindowVisible(h)?"T":"F")+" en="+(IsWindowEnabled(h)?"T":"F")+" ("+r.L+","+r.T+")-("+r.R+","+r.B+")");
     return true;},IntPtr.Zero);
   return l;}
}
"@ -ErrorAction Stop
W "type ok"

$p = Get-Process TeacherMain -ErrorAction SilentlyContinue
if (-not $p) { W "TeacherMain NOT RUNNING"; Get-Content $log -Raw; exit 1 }
W ("pid=" + $p.Id + " session=" + $p.SessionId)

$tops = [D]::Top([uint32]$p.Id)
foreach ($x in $tops) { W ("TOP " + $x) }

# 找标题含「系统登录」的顶层窗口
$target = $null
foreach ($x in $tops) {
    $parts = $x -split '\|'
    if ($parts.Length -ge 3 -and $parts[2] -match '登录') { $target = $parts[0]; break }
}
if ($target) {
    W ("--- children of " + $target + " ---")
    foreach ($c in [D]::Kids([IntPtr][int64]$target)) { W ("   " + $c) }
} else { W "no 系统登录 dialog found" }

# 截图整个虚拟屏幕
try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
    $bmp.Save('C:\Windows\Temp\cap\s1_screen.png', [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose(); $bmp.Dispose()
    W "screenshot saved"
} catch { W ("SCRERR " + $_.Exception.Message) }

W "done"
Get-Content $log -Raw
