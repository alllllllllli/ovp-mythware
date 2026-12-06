# 教师机：在 session 1 交互桌面重新启动 TeacherMain.exe
$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\relaunch.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"=== relaunch $(Get-Date -Format o) ===" | Out-File $log -Encoding utf8

Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class Tk {
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, int pid);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(IntPtr h, uint a, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool DuplicateTokenEx(IntPtr e, uint a, IntPtr at, int il, int tt, out IntPtr n);
    [DllImport("userenv.dll", SetLastError=true)] public static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr tok, bool inherit);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern bool CreateProcessAsUser(IntPtr tok, string app, string cmd, IntPtr pa, IntPtr ta, bool inh,
        uint flags, IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct STARTUPINFO { public int cb; public string r,p,t; public int x,y,xs,ys,xc,yc,fa,fl; public short sw,cb2; public IntPtr r2,i,o,e; }
    [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION { public IntPtr hP,hT; public int pid,tid; }

    public static int Launch(int srcPid, string app, string cmd, string cwd) {
        IntPtr hp = OpenProcess(0x0400, false, srcPid);
        if (hp == IntPtr.Zero) throw new Exception("OpenProcess " + Marshal.GetLastWin32Error());
        IntPtr tok;
        if (!OpenProcessToken(hp, 0x0002|0x0008|0x0001, out tok)) throw new Exception("OpenProcessToken " + Marshal.GetLastWin32Error());
        IntPtr prim;
        if (!DuplicateTokenEx(tok, 0x02000000, IntPtr.Zero, 2, 1, out prim)) throw new Exception("DuplicateTokenEx " + Marshal.GetLastWin32Error());
        IntPtr env = IntPtr.Zero; CreateEnvironmentBlock(out env, prim, false);
        STARTUPINFO si = new STARTUPINFO(); si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        si.lpDesktopName_dummy();
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        bool ok = CreateProcessAsUser(prim, app, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x00000400, env, cwd, ref si, out pi);
        int err = Marshal.GetLastWin32Error();
        if (!ok) throw new Exception("CreateProcessAsUser err=" + err);
        return pi.pid;
    }
}
"@ -ErrorAction Stop
W "type1 ok"
