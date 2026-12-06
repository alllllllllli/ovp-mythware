# 在 session 1 内执行：枚举 TeacherMain 窗口 + 网络状态，写入 inspect.log
$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\inspect.log'
"=== inspect $(Get-Date -Format o) session=$((Get-Process -Id $PID).SessionId) ===" | Out-File $log -Encoding utf8
function W($m) { $m | Out-File $log -Append -Encoding utf8 }

Add-Type -TypeDefinition @"
using System;using System.Text;using System.Collections.Generic;using System.Runtime.InteropServices;
public static class WX{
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
  l.Add("h="+h.ToInt64()+" vis="+(IsWindowVisible(h)?"T":"F")+" cls="+c+" txt="+t+" ("+r.L+","+r.T+")-("+r.R+","+r.B+")");} return true;},IntPtr.Zero);return l;}
}
"@ -ErrorAction Stop
W "type ok"

$p = Get-Process TeacherMain -ErrorAction SilentlyContinue
if (-not $p) { W "TeacherMain NOT RUNNING"; exit 1 }
W ("pid=" + $p.Id + " start=" + $p.StartTime + " session=" + $p.SessionId)
foreach ($x in [WX]::A([uint32]$p.Id)) { W ("  " + $x) }

W "--- UDP 4705 ---"
Get-NetUDPEndpoint -LocalPort 4705 -ErrorAction SilentlyContinue | ForEach-Object { W ("  " + $_.LocalAddress + ":" + $_.LocalPort + " pid=" + $_.OwningProcess) }
W "--- TCP 4806 ---"
Get-NetTCPConnection -LocalPort 4806 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { W ("  " + $_.LocalAddress + ":" + $_.LocalPort + " pid=" + $_.OwningProcess) }
W "done"
