$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\sys2.log'
function W($m) { "$(Get-Date -Format 'HH:mm:ss.fff') $m" | Out-File $log -Append -Encoding utf8 }
"$(Get-Date -Format o) sys2 start pid=$PID session=$((Get-Process -Id $PID).SessionId)" | Out-File $log -Encoding utf8

try {
    Add-Type -TypeDefinition @"
using System;
using System.Text;
using System.Runtime.InteropServices;

public static class Tok {
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr tok);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool DuplicateTokenEx(IntPtr existing, uint access, IntPtr attrs, int impLevel, int tokType, out IntPtr newTok);
    [DllImport("userenv.dll", SetLastError=true)] public static extern bool CreateEnvironmentBlock(out IntPtr env, IntPtr tok, bool inherit);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern bool CreateProcessAsUser(IntPtr tok, string app, string cmd, IntPtr pa, IntPtr ta, bool inherit,
        uint flags, IntPtr env, string cwd, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct STARTUPINFO {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow; public short cbReserved2; public IntPtr lpReserved2;
        public IntPtr hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION {
        public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId;
    }

    public static int LaunchFromPid(int sourcePid, string cmdLine, string cwd) {
        IntPtr hp = OpenProcess(0x0400, false, sourcePid);
        if (hp == IntPtr.Zero) throw new Exception("OpenProcess err=" + Marshal.GetLastWin32Error());
        IntPtr tok;
        if (!OpenProcessToken(hp, 0x0002 | 0x0008 | 0x0001, out tok)) throw new Exception("OpenProcessToken err=" + Marshal.GetLastWin32Error());
        IntPtr prim;
        if (!DuplicateTokenEx(tok, 0x02000000, IntPtr.Zero, 2, 1, out prim)) throw new Exception("DuplicateTokenEx err=" + Marshal.GetLastWin32Error());
        IntPtr env = IntPtr.Zero;
        CreateEnvironmentBlock(out env, prim, false);
        STARTUPINFO si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        si.lpDesktop = "winsta0\\default";
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        bool ok = CreateProcessAsUser(prim, null, cmdLine, IntPtr.Zero, IntPtr.Zero, false, 0x00000400, env, cwd, ref si, out pi);
        int err = Marshal.GetLastWin32Error();
        if (!ok) throw new Exception("CreateProcessAsUser err=" + err);
        return pi.dwProcessId;
    }
}
"@ -ErrorAction Stop
    W "type ok"

    $explorer = Get-Process explorer -EA SilentlyContinue | Where-Object { $_.SessionId -eq 1 } | Select-Object -First 1
    if (-not $explorer) { throw "no explorer in session 1" }
    W "source explorer pid=$($explorer.Id) session=$($explorer.SessionId)"

    $cmd = (Get-Content 'C:\Windows\Temp\cap\launch.txt' -Raw -Encoding UTF8).Trim()
    W "cmd=$cmd"
    $p = [Tok]::LaunchFromPid($explorer.Id, $cmd, 'C:\Users\admin')
    W "launched pid=$p"
} catch {
    W "ERR $($_.Exception.Message)"
}
W "done"
