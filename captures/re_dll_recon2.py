# -*- coding: utf-8 -*-
"""Generic DLL recon: exports, imports, interesting strings, immediate sweep."""
import sys, re, struct
import pefile

PATH = sys.argv[1]
BIN = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=True)
pe.parse_data_directories(directories=[
    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
])
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [(s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress,
        max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
print("=== %s size %d ImageBase %08x ===" % (PATH, len(BIN), IB))
for x in SEC:
    print("  %-8s VA=%08x VSize=%08x Raw=%08x RSize=%08x" % x)

def o2r(off):
    for nm, va, sz, ro, rs in SEC:
        if ro <= off < ro + rs:
            return va + (off - ro)
    return None

print("\n=== IMPORTS ===")
for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    names = [(imp.name.decode("latin1") if imp.name else "#%d" % imp.ordinal, imp.address) for imp in d.imports]
    print(" -- %s (%d)" % (d.dll.decode("latin1"), len(names)))
    if any(k in d.dll.decode("latin1").lower() for k in ("ws2_32", "wsock", "mswsock", "iphlpapi")):
        for n, a in names:
            print("    %08x %s" % (a, n))

print("\n=== EXPORTS (filtered) ===")
if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
    pat = re.compile(r"(?i)(multicast|group|socket|join|bind|net|addr|ip|recv|send|start|stop|create)")
    for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        n = (e.name or b"").decode("latin1")
        if pat.search(n):
            print("  %08x %s" % (IB + e.address, n))

print("\n=== STRINGS: dotted IPs / tag-like ===")
for m in re.finditer(rb"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)", BIN):
    rva = o2r(m.start())
    print("  %s  off %06x rva %s  ctx=%r" % (m.group(0).decode(),
          m.start(), ("%06x" % rva) if rva else "-", BIN[max(0, m.start()-24):m.start()+24]))

print("\n=== IMM SWEEP (multicast addresses, optnames, ports) ===")
for label, vals in (("225.2.2.1/224.50.50.42", [0x010202E1, 0x2A3232E0, 0xE1020201, 0x2A323232]),
                    ("optnames 4/9/11/12", [4, 9, 11, 12]),
                    ("ports", [5512, 4705, 4809, 59221, 59222])):
    print(" --", label)
    for v in vals:
        hits = []
        for i in range(0, len(BIN) - 4):
            if struct.unpack_from("<I", BIN, i)[0] == v:
                r = o2r(i)
                if r:
                    hits.append(r)
        print("    %08x -> %s" % (v, ", ".join("%06x" % h for h in hits[:12]) or "-"))
