# -*- coding: utf-8 -*-
"""Extract ASCII+UTF16 strings with RVAs, filter by keywords."""
import sys, re, pefile

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe"
BIN = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=True)
SEC = [(s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
        s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def secname(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return nm
    return "?"

def o2r(off):
    for nm, va, sz, ro, rs in SEC:
        if ro <= off < ro + rs and off - ro < sz:
            return va + (off - ro)
    return None

lo = int(sys.argv[1], 16)
hi = int(sys.argv[2], 16)
kw = sys.argv[3].split(",") if len(sys.argv) > 3 else None

# map rva range to offsets
def r2o(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return ro + (rva - va)
    return None

o1, o2 = r2o(lo), r2o(hi)
buf = BIN[o1:o2]
base = lo
print("scan RVA %08x-%08x (%d bytes) in %s" % (lo, hi, len(buf), secname(lo)))
pat = re.compile(rb"[\x20-\x7e]{4,}")
for m in pat.finditer(buf):
    s = m.group().decode("latin1")
    if kw and not any(k.lower() in s.lower() for k in kw):
        continue
    print("  %08x  %s" % (base + m.start(), s))
print("---- UTF-16LE ----")
pat16 = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
for m in pat16.finditer(buf):
    s = m.group().decode("utf-16-le", "ignore")
    if kw and not any(k.lower() in s.lower() for k in kw):
        continue
    print("  %08x  %s" % (base + m.start(), s))
