$ErrorActionPreference = 'Continue'
$d = 'C:\Users\admin\dcap'
New-Item -ItemType Directory -Force -Path $d | Out-Null
$log = "$d\memscan2.log"
function W($m) { $m | Out-File $log -Append -Encoding UTF8 }
"$(Get-Date -Format o) start" | Out-File $log -Encoding UTF8

Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class MemScan2 {
    [StructLayout(LayoutKind.Sequential)]
    public struct MBI {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern IntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI mbi, IntPtr len);
    [DllImport("kernel32.dll", SetLastError=true)] public static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);

    public static long Regions = 0, Readable = 0, BytesRead = 0;

    public static List<string> Scan(int pid, byte[] needle, string label, int maxHits, int context) {
        var hits = new List<string>();
        IntPtr h = OpenProcess(0x0410 | 0x0010, false, pid);
        if (h == IntPtr.Zero) { hits.Add("OPENPROCESS-FAILED err=" + Marshal.GetLastWin32Error()); return hits; }
        long addr = 0x10000;
        long maxAddr = 0x7FFF0000;
        MBI mbi;
        int mbiSize = Marshal.SizeOf(typeof(MBI));
        byte[] buf = new byte[8 * 1024 * 1024];
        while (addr < maxAddr && hits.Count < maxHits) {
            if (VirtualQueryEx(h, new IntPtr((int)addr), out mbi, new IntPtr(mbiSize)) == IntPtr.Zero) break;
            long baseAddr = mbi.BaseAddress.ToInt64();
            long size = mbi.RegionSize.ToInt64();
            if (size <= 0) break;
            Regions++;
            bool committed = (mbi.State == 0x1000);
            bool noaccess = (mbi.Protect & 0x01) != 0;
            bool guard = (mbi.Protect & 0x100) != 0;
            if (committed && !noaccess && !guard) {
                Readable++;
                long off = 0;
                while (off < size && hits.Count < maxHits) {
                    int chunk = (int)Math.Min((long)buf.Length, size - off);
                    IntPtr got;
                    if (ReadProcessMemory(h, new IntPtr((int)(baseAddr + off)), buf, new IntPtr(chunk), out got) && got.ToInt64() > 0) {
                        int n = (int)got.ToInt64();
                        BytesRead += n;
                        for (int i = 0; i + needle.Length <= n; i++) {
                            if (buf[i] != needle[0]) continue;
                            bool ok = true;
                            for (int j = 1; j < needle.Length; j++) { if (buf[i + j] != needle[j]) { ok = false; break; } }
                            if (!ok) continue;
                            int cstart = Math.Max(0, i - context);
                            int clen = Math.Min(n - cstart, context * 2 + needle.Length);
                            var sb = new StringBuilder();
                            for (int k = 0; k < clen; k++) sb.Append(buf[cstart + k].ToString("X2"));
                            hits.Add(String.Format("{0} VA=0x{1:X8} prot=0x{2:X2} type={3} ctx={4}",
                                label, baseAddr + off + i, mbi.Protect, mbi.Type, sb.ToString()));
                            if (hits.Count >= maxHits) break;
                        }
                    } else {
                        // 该块读不了，按 64KB 步进，避免整段丢弃
                        if (chunk <= 65536) break;
                        chunk = 65536;
                    }
                    off += chunk;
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
W ('pid=' + $p.Id)

$patterns = @(
    @{ n = 'LE-108';  b = [byte[]](0x6C,0x64,0xA8,0xC0) },
    @{ n = 'LE-165';  b = [byte[]](0xA5,0x64,0xA8,0xC0) },
    @{ n = 'BE-108';  b = [byte[]](0xC0,0xA8,0x64,0x6C) },
    @{ n = 'BE-165';  b = [byte[]](0xC0,0xA8,0x64,0xA5) },
    @{ n = 'ASC-108'; b = [Text.Encoding]::ASCII.GetBytes('192.168.100.108') },
    @{ n = 'ASC-165'; b = [Text.Encoding]::ASCII.GetBytes('192.168.100.165') },
    @{ n = 'UNI-108'; b = [Text.Encoding]::Unicode.GetBytes('192.168.100.108') }
)
foreach ($pt in $patterns) {
    W ('--- ' + $pt.n + ' ---')
    $hits = [MemScan2]::Scan($p.Id, $pt.b, $pt.n, 12, 32)
    if ($hits.Count -eq 0) { W '  (no hit)' }
    foreach ($h in $hits) { W ('  ' + $h) }
}
W ('STATS regions=' + [MemScan2]::Regions + ' readable=' + [MemScan2]::Readable + ' bytesRead=' + [MemScan2]::BytesRead)
W 'done'