# -*- coding: utf-8 -*-
"""Callers finder + literal search across whole image (ASCII + UTF-16 + raw)."""
import sys, struct, pefile

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe"
BIN = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [(s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
        s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def r2o(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return ro + (rva - va)
    return None

def o2r(off):
    for nm, va, sz, ro, rs in SEC:
        if ro <= off < ro + rs and off - ro < sz:
            return va + (off - ro)
    return None

def norm(v):
    v = int(v, 16) if isinstance(v, str) else v
    return v - IB if v >= IB else v

TRO = None
for nm, va, sz, ro, rs in SEC:
    if nm == ".text":
        TRO, TVA, TSZ = ro, va, rs

def callers(target_rva):
    tgt_va = IB + target_rva
    out = []
    buf = BIN[TRO:TRO + TSZ]
    s = 0
    while True:
        i = buf.find(b"\xe8", s)
        if i < 0:
            break
        rel = struct.unpack("<i", buf[i + 1:i + 5])[0]
        va = IB + TVA + i
        if (va + 5 + rel) & 0xffffffff == tgt_va:
            out.append(TVA + i)
        s = i + 1
    return out

def lit(needle, wide=False):
    pat = needle.encode("utf-16-le") if wide else needle.encode("latin1")
    out = []
    s = 0
    while True:
        i = BIN.find(pat, s)
        if i < 0:
            break
        r = o2r(i)
        if r is not None:
            out.append(r)
        s = i + 1
    return out

cmd = sys.argv[1]
if cmd == "callers":
    for a in sys.argv[2:]:
        t = norm(a)
        cs = callers(t)
        print("== callers of %08x : %d" % (t, len(cs)))
        for c in cs:
            print("    call at %08x" % c)
elif cmd == "lit":
    arg = sys.argv[2]
    print("ASCII %r -> %s" % (arg, ["%08x" % x for x in lit(arg)]))
    print("UTF16 %r -> %s" % (arg, ["%08x" % x for x in lit(arg, True)]))
