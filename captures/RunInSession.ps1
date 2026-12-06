param(
    [Parameter(Mandatory=$true)][string]$FilePath,
    [string]$Arguments = "",
    [string]$WorkDir = "C:\Windows\Temp\cap",
    [switch]$Wait,
    [int]$WaitSeconds = 30
)

$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class SessionRunner
{
    [DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError=true)]
    public static extern bool WTSQueryUserToken(uint sessionId, out IntPtr phToken);

    [DllImport("advapi32.dll", SetLastError=true)]
    public static extern bool DuplicateTokenEx(IntPtr hExistingToken, uint dwDesiredAccess,
        IntPtr lpTokenAttributes, int ImpersonationLevel, int TokenType, out IntPtr phNewToken);

    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern bool CreateProcessAsUser(IntPtr hToken, string lpApplicationName, string lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags,
        IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("advapi32.dll", SetLastError=true)]
    public static extern bool CreateProcessAsUser(IntPtr hToken, string lpApplicationName, string lpCommandLine,
        IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags,
        IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFO lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation, IntPtr lpMisc);

    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    public static int RunInActiveSession(string cmdLine, string workDir, out uint pidOut)
    {
        pidOut = 0;
        uint sessionId = WTSGetActiveConsoleSessionId();
        IntPtr token = IntPtr.Zero;
        if (!WTSQueryUserToken(sessionId, out token))
            throw new Exception("WTSQueryUserToken failed: " + Marshal.GetLastWin32Error());

        IntPtr primary = IntPtr.Zero;
        if (!DuplicateTokenEx(token, 0x02000000, IntPtr.Zero, 2, 1, out primary))
            throw new Exception("DuplicateTokenEx failed: " + Marshal.GetLastWin32Error());

        STARTUPINFO si = new STARTUPINFO();
        si.cb = Marshal.SizeOf(typeof(STARTUPINFO));
        si.lpDesktop = "winsta0\\default";
        si.wShowWindow = 0;

        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        bool ok = CreateProcessAsUser(primary, null, cmdLine, IntPtr.Zero, IntPtr.Zero, false, 0x00000010,
            IntPtr.Zero, workDir, ref si, out pi);
        int err = Marshal.GetLastWin32Error();
        CloseHandle(token);
        CloseHandle(primary);
        if (!ok) throw new Exception("CreateProcessAsUser failed: " + err);
        pidOut = (uint)pi.dwProcessId;
        if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);
        if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
        return 0;
    }
}
"@

$pidOut = 0
[SessionRunner]::RunInActiveSession($FilePath + " " + $Arguments, $WorkDir, [ref]$pidOut) | Out-Null
"launched pid=$pidOut"
