$ErrorActionPreference = 'Continue'
$log = 'C:\Windows\Temp\cap\sys_launch.log'
function W($m) { "$(Get-Date -Format o) $m" | Out-File $log -Append -Encoding utf8 }

"$(Get-Date -Format o) sys_launch start pid=$PID session=$((Get-Process -Id $PID).SessionId) user=$env:USERNAME" | Out-File $log -Encoding utf8

try {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class SessRun {
    [DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", SetLastError=true)] public static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess, IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CreateProcessAsUser(IntPtr hToken, string lpApplicationName, string lpCommandLine, IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags, IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct STARTUPINFO {
        public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
        public int dwX; public int dwY; public int dwXSize; public int dwYSize; public int dwXCountChars; public int dwYCountChars;
        public int dwFillAttribute; public int dwFlags; public short wShowWindow; public short cbReserved2; public IntPtr lpReserved2;
        public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION {
        public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId;
    }
    public static uint Run(string cmdLine, string workDir) {
        uint sid = WTSGetActiveConsoleSessionId();
        IntPtr tok;
        if (!WTSQueryUserToken(sid, out tok)) throw new Exception("WTSQueryUserToken err=" + Marshal.GetLastWin32Error() + " sid=" + sid);
        IntPtr prim;
        if (!DuplicateTokenEx(tok, 0x02000000, IntPtr.Zero, 2, 1, out prim)) throw new Exception("DuplicateTokenEx err=" + Marshal.GetLastWin32Error());
        STARTUPINFO si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        si.lpDesktop = "winsta0\\default";
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        bool ok = CreateProcessAsUser(prim, null, cmdLine, IntPtr.Zero, IntPtr.Zero, false, 0x00000010, IntPtr.Zero, workDir, ref si, out pi);
        int err = Marshal.GetLastWin32Error();
        if (!ok) throw new Exception("CreateProcessAsUser err=" + err);
        return (uint)pi.dwProcessId;
    }
}
"@ -ErrorAction Stop
    W "type ok"
    $cmd = (Get-Content 'C:\Windows\Temp\cap\launch.txt' -Raw -Encoding UTF8).Trim()
    W "cmd=$cmd"
    $newPid = [SessRun]::Run($cmd, 'C:\Windows\Temp\cap')
    W "launched pid=$newPid"
} catch {
    W "ERR $($_.Exception.Message)"
}
W "done"
