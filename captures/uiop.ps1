# 鏁欏笀绔?UI 鎿嶄綔宸ワ紙鍦?session 1 鍐呮墽琛岋級
# 閫氳繃 C:\Windows\Temp\cap\ui_cmd.txt 涓嬫寚浠わ紝姣忚涓€鏉★細
#   restore            杩樺師+鍓嶇疆涓荤獥鍙?#   shot <name>        鎴浘鍒?C:\Windows\Temp\cap\<name>.png
#   rclick <x> <y>     鍙抽敭
#   click <x> <y>      宸﹂敭
#   menus              鏋氫妇鎵€鏈?#32768 寮圭獥鍙婂叾鏂囨湰
#   wins               鏋氫妇 TeacherMain 鍏ㄩ儴椤跺眰绐楀彛
$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\ui.log'
$cmdFile = 'C:\Windows\Temp\cap\ui_cmd.txt'
"=== ui $(Get-Date -Format o) session=$((Get-Process -Id $PID).SessionId) ===" | Out-File $log -Encoding utf8
function W($m) { $m | Out-File $log -Append -Encoding utf8 }

Add-Type -TypeDefinition @"
using System;using System.Text;using System.Collections.Generic;using System.Runtime.InteropServices;
public static class UI{
 public delegate bool E(IntPtr h,IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumWindows(E cb,IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p, E cb, IntPtr l);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint p);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetClassNameW(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll",CharSet=CharSet.Unicode)] public static extern int GetWindowTextW(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
 [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
 [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
 [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr h);
 [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hh, bool rep);
 [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
 [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
 [StructLayout(LayoutKind.Sequential)] public struct RECT{public int L,T,R,B;}
 public const uint LD=0x0002, LU=0x0004, RD=0x0008, RU=0x0010, KEYUP=0x0002, KEYDOWN=0x0000;
 [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
 public static void Key(byte vk){ keybd_event(vk,0,KEYDOWN,UIntPtr.Zero); System.Threading.Thread.Sleep(60); keybd_event(vk,0,KEYUP,UIntPtr.Zero); System.Threading.Thread.Sleep(300); }

 public static void Move(int x,int y){ SetCursorPos(x,y); System.Threading.Thread.Sleep(180); }
 public static void LClick(int x,int y){ Move(x,y); mouse_event(LD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(70); mouse_event(LU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(500); }
 public static void RClick(int x,int y){ Move(x,y); mouse_event(RD,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(70); mouse_event(RU,0,0,0,UIntPtr.Zero); System.Threading.Thread.Sleep(800); }

 public static List<string> All(uint pid){var l=new List<string>();EnumWindows((h,p)=>{uint q;GetWindowThreadProcessId(h,out q);if(q==pid){
  var c=new StringBuilder(256);GetClassNameW(h,c,256);
  var t=new StringBuilder(512);GetWindowTextW(h,t,512);
  RECT r;GetWindowRect(h,out r);
  l.Add("h="+h.ToInt64()+"|vis="+(IsWindowVisible(h)?"T":"F")+"|cls="+c+"|txt="+t+"|rect="+r.L+","+r.T+","+r.R+","+r.B);}
  return true;},IntPtr.Zero);return l;}

 // 鏋氫妇鎵€鏈?#32768锛堣彍鍗曞脊绐楋級锛岃瀹冧滑鐨勫瓙绐楀彛鏂囨湰
 public static List<string> Menus(uint pid){var l=new List<string>();EnumWindows((h,p)=>{uint q;GetWindowThreadProcessId(h,out q);if(q==pid){
  var c=new StringBuilder(256);GetClassNameW(h,c,256);
  if(c.ToString()=="#32768"){
    RECT r;GetWindowRect(h,out r);
    l.Add("MENU h="+h.ToInt64()+" rect="+r.L+","+r.T+","+r.R+","+r.B);
    EnumChildWindows(h,(ch,cp)=>{
      var cc=new StringBuilder(256);GetClassNameW(ch,cc,256);
      var ct=new StringBuilder(512);GetWindowTextW(ch,ct,512);
      RECT cr;GetWindowRect(ch,out cr);
      l.Add("   item h="+ch.ToInt64()+" cls="+cc+" txt=\""+ct+"\" rect="+cr.L+","+cr.T+","+cr.R+","+cr.B);
      return true;},IntPtr.Zero);
  }}
  return true;},IntPtr.Zero);return l;}
}
"@ -ErrorAction Stop
W "type ok"

$tp = Get-Process TeacherMain -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $tp) { W "NO TEACHERMAIN"; Get-Content $log -Raw; exit }
$TPID = [uint32]$tp.Id
W "teacher pid=$TPID session=$($tp.SessionId)"
$main = [IntPtr]::Zero
foreach ($w in [UI]::All($TPID)) {
    if ($w -match 'cls=#32770' -and $w -match '极域课堂|课堂管理系统') {
        $main = [IntPtr][int64](($w -split '\|')[0] -replace 'h=','')
        W ("main found: " + $w)
        break
    }
}
if ($main -eq [IntPtr]::Zero) { W "NO MAIN WINDOW"; Get-Content $log -Raw; exit }

function Shot($name) {
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
        $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
        $g = [System.Drawing.Graphics]::FromImage($bmp)
        $g.CopyFromScreen($b.X, $b.Y, 0, 0, $bmp.Size)
        $p = "C:\Windows\Temp\cap\$name.png"
        $bmp.Save($p, [System.Drawing.Imaging.ImageFormat]::Png)
        $g.Dispose(); $bmp.Dispose()
        W ("shot $name ok " + (Get-Item $p).Length + " bytes")
    } catch { W ("SCRERR " + $_.Exception.Message) }
}

if (-not (Test-Path $cmdFile)) { W "no cmd file"; Get-Content $log -Raw; exit }

foreach ($raw in Get-Content $cmdFile) {
    $line = $raw.Trim()
    if ($line -eq '' -or $line.StartsWith('#')) { continue }
    $a = $line -split '\s+'
    W ("CMD: " + $line)
    switch ($a[0]) {
        'restore' {
            [void][UI]::ShowWindow($main, 9)     # SW_RESTORE
            [void][UI]::MoveWindow($main, 0, 0, 1280, 760, $true)
            [void][UI]::BringWindowToTop($main)
            [void][UI]::SetForegroundWindow($main)
            Start-Sleep -Milliseconds 900
            W "  restored"
        }
        'shot' { Shot $a[1] }
        'rclick' { [UI]::RClick([int]$a[1], [int]$a[2]); W ("  rclick " + $a[1] + "," + $a[2]) }
        'click' { [UI]::LClick([int]$a[1], [int]$a[2]); W ("  click " + $a[1] + "," + $a[2]) }
        'key'   { [UI]::Key([byte][int]$a[1]); W ("  key " + $a[1]) }
        'esc'   { [UI]::Key(27); W "  esc" }
        'menus' { foreach ($m in [UI]::Menus($TPID)) { W ("  " + $m) } }
        'wins'  { foreach ($w in [UI]::All($TPID)) { W ("  " + $w) } }
        default { W ("  UNKNOWN " + $line) }
    }
    Start-Sleep -Milliseconds 250
}
W "done"
Get-Content $log -Raw


