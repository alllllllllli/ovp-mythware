$ErrorActionPreference='SilentlyContinue'
Add-Type -TypeDefinition @"
using System;using System.Text;using System.Collections.Generic;using System.Runtime.InteropServices;
public static class WA{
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
  l.Add("h="+h.ToInt64()+" vis="+(IsWindowVisible(h)?"T":"F")+" cls="+c+" txt=\""+t+"\" rect=("+r.L+","+r.T+")-("+r.R+","+r.B+")");}
  return true;},IntPtr.Zero);return l;}
 public static List<string> Kids(IntPtr parent){var l=new List<string>();EnumChildWindows(parent,(h,p)=>{
   var c=new StringBuilder(256);GetClassNameW(h,c,256);
   var t=new StringBuilder(512);GetWindowTextW(h,t,512);
   l.Add("h="+h.ToInt64()+" cls="+c+" txt=\""+t+"\" vis="+(IsWindowVisible(h)?"T":"F"));
   return true;},IntPtr.Zero);return l;}
}
"@
$p = Get-Process TeacherMain
if (-not $p) { Write-Output "NOT RUNNING"; exit }
Write-Output ("pid=" + $p.Id)
Write-Output "=== 全部顶层窗口（含隐藏） ==="
$all = [WA]::All([uint32]$p.Id)
foreach($x in $all){ Write-Output ("  " + $x) }
Write-Output ""
Write-Output "=== 是否有窗口标题含「签到」 ==="
$sign = $all | Where-Object { $_ -match '签到' }
if ($sign) { foreach($x in $sign){ Write-Output ("  HIT: " + $x) } } else { Write-Output "  (无)" }
