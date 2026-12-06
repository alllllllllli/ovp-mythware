$ErrorActionPreference='SilentlyContinue'
Add-Type -TypeDefinition @"
using System;using System.Text;using System.Collections.Generic;using System.Runtime.InteropServices;
public static class W{
 public delegate bool E(IntPtr h,IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumWindows(E cb,IntPtr l);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
 [StructLayout(LayoutKind.Sequential)] public struct RECT{public int L,T,R,B;}
 public static List<string> A(uint pid){var l=new List<string>();EnumWindows((h,p)=>{uint q;GetWindowThreadProcessId(h,out q);if(q==pid){
  var c=new StringBuilder(256);GetClassNameW(h,c,256);
  var t=new StringBuilder(512);GetWindowTextW(h,t,512);
  RECT r;GetWindowRect(h,out r);
  l.Add("vis="+(IsWindowVisible(h)?"T":"F")+" | "+c+" | "+t+" | ("+r.L+","+r.T+")-("+r.R+","+r.B+")");} return true;},IntPtr.Zero);return l;}
}
"@
$p = Get-Process TeacherMain
Write-Output ("=== TeacherMain pid=" + $p.Id + " ===")
foreach($x in [W]::A([uint32]$p.Id)){ Write-Output ("  " + $x) }
Write-Output "=== UDP 4705 ==="
Get-NetUDPEndpoint -LocalPort 4705 | Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize
Write-Output "=== TCP 4806 ==="
Get-NetTCPConnection -LocalPort 4806 -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess | Format-Table -AutoSize
