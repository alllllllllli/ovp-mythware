$ErrorActionPreference = 'Continue'
$d = 'C:\Users\admin\dcap'
New-Item -ItemType Directory -Force -Path $d | Out-Null
$log = "$d\memscan.log"
function W($m) { $m | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start" | Out-File $log -Encoding UTF8

Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class MemScan {
    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }
    [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")] public static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MEMORY_BASIC_INFORMATION mbi, IntPtr len);
    [DllImport("kernel32.dll")] public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);

    public static List<string> Scan(int pid, byte[] needle, int maxHits, int context) {
        var hits = new List<string>();
        IntPtr h = OpenProcess(0x0410, false, pid);
        if (h == IntPtr.Zero) { hits.Add("OPENPROCESS-FAILED err=" + Marshal.GetLastWin32Error()); return hits; }
        long addr = 0x10000;
        long maxAddr = 0x7FFFFFFF;
        MEMORY_BASIC_INFORMATION mbi;
        int mbiSize = Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));
        byte[] buf = null;
        while (addr < maxAddr && hits.Count < maxHits) {
            if (VirtualQueryEx(h, new IntPtr(addr), out mbi, new IntPtr(mbiSize)) == IntPtr.Zero) break;
            long baseAddr = mbi.BaseAddress.ToInt64();
            long size = mbi.RegionSize.ToInt64();
            bool readable = (mbi.State == 0x1000) && ((mbi.Protect & 0x100) == 0) &&
                            ((mbi.Protect & 0x01) != 0 || (mbi.Protect & 0x02) != 0 ||
                             (mbi.Protect & 0x04) != 0 || (mbi.Protect & 0x08) != 0 ||
                             (mbi.Protect & 0x20) != 0 || (mbi.Protect & 0x40) != 0 ||
                             (mbi.Protect & 0x80) != 0);
            if (readable && size > 0 && size < 64L * 1024 * 1024) {
                if (buf == null || buf.Length < size) buf = new byte[size];
                IntPtr got;
                if (ReadProcessMemory(h, new IntPtr(baseAddr), buf, new IntPtr(size), out got) && got.ToInt64() > 0) {
                    long n = got.ToInt64();
                    for (long i = 0; i + needle.Length <= n; i++) {
                        bool ok = true;
                        for (int j = 0; j < needle.Length; j++) { if (buf[i + j] != needle[j]) { ok = false; break; } }
                        if (!ok) continue;
                        long va = baseAddr + i;
                        long cstart = Math.Max(0, i - context);
                        long clen = Math.Min(n - cstart, context * 2 + needle.Length);
                        var sb = new StringBuilder();
                        for (long k = 0; k < clen; k++) sb.Append(buf[cstart + k].ToString("X2"));
                        hits.Add(String.Format("VA=0x{0:X8} prot=0x{1:X2} type={2} ctx={3}", va, mbi.Protect, mbi.Type, sb.ToString()));
                        if (hits.Count >= maxHits) break;
                    }
                }
            }
            long next = baseAddr + size;
            if (next <= addr) break;
            addr = next;
        }
        CloseHandle(h);
        return hits;
    }
}
"@ -ErrorAction SilentlyContinue

$p = Get-Process StudentMain -ErrorAction SilentlyContinue
if (-not $p) { W 'STUDENTMAIN NOT RUNNING'; W 'done'; return }
W ('pid=' + $p.Id + ' modules=' + $p.Modules.Count)
foreach ($m in $p.Modules) { W ('  MOD ' + $m.ModuleName + ' base=0x' + $m.BaseAddress.ToInt64().ToString('X') + ' size=' + $m.ModuleMemorySize) }

# Little-endian byte patterns: 192.168.100.108 -> 6C 64 A8 C0 ; 192.168.100.165 -> A5 64 A8 C0
$pat108 = [byte[]](0x6C, 0x64, 0xA8, 0xC0)
$pat165 = [byte[]](0xA5, 0x64, 0xA8, 0xC0)
$pat142 = [byte[]](0x8E, 0x64, 0xA8, 0xC0)

W '--- scan .108 ---'
foreach ($h in [MemScan]::Scan($p.Id, $pat108, 40, 24)) { W $h }
W '--- scan .165 ---'
foreach ($h in [MemScan]::Scan($p.Id, $pat165, 40, 24)) { W $h }
W '--- scan .142 ---'
foreach ($h in [MemScan]::Scan($p.Id, $pat142, 10, 24)) { W $h }
W 'done'