# -*- coding: utf-8 -*-
"""LibBaseTrans.dll recon: PE, exports, imports, multicast/tag constant sweep."""
import os, re, struct
import pefile

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\bin\LibBaseTrans.dll"
BIN = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=True)
pe.parse_data_directories(directories=[
    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT'],
])
IB = pe.OPTIONAL_HEADER.ImageBase
print("=== FILE ===")
print("size", len(BIN), "ImageBase %08x" % IB, "EP %08x" % pe.OPTIONAL_HEADER.AddressOfEntryPoint)
print("SizeOfImage %08x" % pe.OPTIONAL_HEADER.SizeOfImage)
SEC = [(s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress,
        max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
for x in SEC:
    print("  %-8s VA=%08x VSize=%08x Raw=%08x RSize=%08x" % x)

def r2o(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return ro + (rva - va)
    return None

def read(rva, n):
    o = r2o(rva)
    return BIN[o:o + n] if o is not None else b""

def secname(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return nm
    return "?"

print("\n=== EXPORTS ===")
if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
    for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
        print("  ord %-4s %08x  %s" % (e.ordinal, IB + e.address, (e.name or b"").decode("latin1")))
else:
    print("  (none)")

print("\n=== IMPORTS ===")
IAT = {}
for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    dll = d.dll.decode("latin1")
    print(" -- %s" % dll)
    for imp in d.imports:
        nm = imp.name.decode("latin1") if imp.name else "#%d" % imp.ordinal
        IAT[imp.address] = "%s!%s" % (dll.split(".")[0], nm)
        print("    %08x %s" % (imp.address, nm))

print("\n=== DELAY IMPORTS ===")
for d in getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", []):
    dll = d.dll.decode("latin1")
    print(" -- %s" % dll)
    for imp in d.imports:
        nm = imp.name.decode("latin1") if imp.name else "#%d" % imp.ordinal
        print("    %08x %s" % (imp.address, nm))
        IAT[imp.address] = "%s!%s(D)" % (dll.split(".")[0], nm)

print("\n=== ASCII STRING SWEEP (len>=4) ===")
cur = b""
start = 0
out = []
for i, b in enumerate(BIN):
    if 32 <= b < 127:
        if not cur:
            start = i
        cur += bytes([b])
    else:
        if len(cur) >= 4:
            out.append((start, cur.decode("latin1")))
        cur = b""
if len(cur) >= 4:
    out.append((start, cur.decode("latin1")))
print("count", len(out))
kw = re.compile(r"(?i)(anno|logi|logx|srnt|dent|dmoc|multicast|225\.|224\.|join|teacher|discover|group|LISTEN|BIND|SSDP|239\.)")
for off, s in out:
    if kw.search(s):
        rva = None
        for nm, va, sz, ro, rs in SEC:
            if ro <= off < ro + rs:
                rva = va + (off - ro)
        print("  %08x %s" % (rva or 0, s))

print("\n=== UNICODE STRING SWEEP ===")
u = BIN.decode("utf-16-le", errors="ignore")
for m in re.finditer(r"(?i)[\x20-\x7e]{4,}", u):
    s = m.group(0)
    if kw.search(s):
        print("  off~%08x %s" % (m.start(), s))
