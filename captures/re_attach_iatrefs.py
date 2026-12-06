# -*- coding: utf-8 -*-
"""Map all .text references to IAT slots; optionally filter by symbol substring."""
import sys, struct, pefile

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe"
BIN = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [(s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
        s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

IAT = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in d.imports:
        nm = imp.name.decode("latin1") if imp.name else "#%d" % imp.ordinal
        IAT[imp.address] = "%s!%s" % (d.dll.decode("latin1").split(".")[0], nm)

def r2o(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return ro + (rva - va)
    return None

TEXT = None
TORO = None
for nm, va, sz, ro, rs in SEC:
    if nm == ".text":
        TEXT, TORO, TVA, TSZ = BIN[ro:ro + rs], ro, va, rs

def hits_for(va):
    pat = struct.pack("<I", va)
    out, s = [], 0
    while True:
        i = TEXT.find(pat, s)
        if i < 0:
            break
        ctx = TEXT[max(0, i - 6):i + 6]
        out.append((TVA + i, ctx.hex(" ")))
        s = i + 1
    return out

kw = sys.argv[1] if len(sys.argv) > 1 else ""
rows = []
for va in sorted(IAT):
    name = IAT[va]
    if kw and kw.lower() not in name.lower():
        continue
    hs = hits_for(va)
    rows.append((name, va, hs))

for name, va, hs in rows:
    print("\n### %s   IAT=%08x   refs=%d" % (name, va, len(hs)))
    for a, c in hs[:14]:
        print("     %08x   %s" % (a, c))
