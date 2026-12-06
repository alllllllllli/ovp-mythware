# 用 explorer(session1) token 启动指定脚本，结果只写文件，避免 ssh 管道问题
$ErrorActionPreference = 'Continue'
$out = 'C:\Windows\Temp\cap\launch_res.txt'
$target = 'C:\Windows\Temp\cap\dlg_children.ps1'
"=== launcher $(Get-Date -Format o) session=$((Get-Process -Id $PID).SessionId) ===" | Out-File $out -Encoding utf8

try {
    Add-Type -TypeDefinition @"
using System;using System.Runtime.InteropServices;
public static class Tok2 {
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint a, bool i, int pid);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(IntPtr h, uint a, out IntPtr t);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool DuplicateTokenEx(IntPtr e, uint a, IntPtr at, int il, int tt, out IntPtr n);
    [DllImport("userenv.dll", SetLastError=true)] public static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr tok, bool inherit);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern bool CreateProcessAsUser(IntPtr tok, string app, string cmd, IntPtr pa, IntPtr ta, bool inh,
        uint flags, IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct STARTUPINFO { public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int x,y,xs,ys,xc,yc,fa,fl; public short sw,cb2; public IntPtr r2,i,o,e; }
    [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION { public IntPtr hP,hT; public int pid,tid; }
    public static int Launch(int srcPid, string cmd, string cwd) {
        IntPtr hp = OpenProcess(0x0400, false, srcPid);
        if (hp == IntPtr.Zero) throw new Exception("OpenProcess " + Marshal.GetLastWin32Error());
        IntPtr tok;
        if (!OpenProcessToken(hp, 0x0002|0x0008|0x0001, out tok)) throw new Exception("OpenProcessToken " + Marshal.GetLastWin32Error());
        IntPtr prim;
        if (!DuplicateTokenEx(tok, 0x02000000, IntPtr.Zero, 2, 1, out prim)) throw new Exception("DuplicateTokenEx " + Marshal.GetLastWin32Error());
        IntPtr env = IntPtr.Zero; CreateEnvironmentBlock(out env, prim, false);
        STARTUPINFO si = new STARTUPINFO(); si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        si.lpDesktop = "winsta0\\default";
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        bool ok = CreateProcessAsUser(prim, null, cmd, IntPtr.Zero, IntPtr.Zero, false, 0x00000400, env, cwd, ref si, out pi);
        if (!ok) throw new Exception("CreateProcessAsUser err=" + Marshal.GetLastWin32Error());
        return pi.pid;
    }
}
"@ -ErrorAction Stop
    "type ok" | Out-File $out -Append -Encoding utf8

    $explorer = Get-Process explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq 1 } | Select-Object -First 1
    "explorer pid=$($explorer.Id)" | Out-File $out -Append -Encoding utf8
    $cmd = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File ' + $target
    $p = [Tok2]::Launch($explorer.Id, $cmd, 'C:\Users\admin')
    "launched pid=$p" | Out-File $out -Append -Encoding utf8
} catch {
    "ERR $($_.Exception.Message)" | Out-File $out -Append -Encoding utf8
}
"done" | Out-File $out -Append -Encoding utf8
