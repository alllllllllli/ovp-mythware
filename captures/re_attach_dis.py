# -*- coding: utf-8 -*-
"""Disassembly helper v2: IAT annotation, fn/dump/xref/globals."""
import sys, struct, os, re
import pefile
from capstone import *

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

# ordinals
ORDS = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in d.imports:
        if imp.name is None:
            ORDS[imp.address] = imp.ordinal

def r2o(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return ro + (rva - va)
    return None

def secname(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return nm
    return "?"

def read(rva, n):
    o = r2o(rva)
    return BIN[o:o + n] if o is not None else b""

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def annot(ins):
    t = ""
    try:
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_INVALID and op.mem.index == X86_REG_INVALID:
                va = op.mem.disp & 0xffffffff
                if va in IAT:
                    t += "   ; -> %s" % IAT[va]
    except Exception:
        pass
    return t

def disasm(rva, n):
    code = read(rva, n)
    out = []
    for ins in md.disasm(code, IB + rva):
        out.append("  %08x  %-20s %s %s%s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, annot(ins)))
    return "\n".join(out)

def find_fn_start(rva, back=0x800):
    start = max(0x1000, rva - back)
    best = None
    i = rva
    while i > start:
        i -= 1
        o = r2o(i)
        if o is None or o < 3:
            continue
        if BIN[o] == 0xCC and BIN[o - 1] == 0xCC and BIN[o - 2] == 0xCC:
            cand = i + 1
            o2 = r2o(cand)
            while o2 is not None and BIN[o2] == 0xCC:
                cand += 1
                o2 = r2o(cand)
            if cand <= rva:
                best = cand
                break
    return best if best is not None else rva

def find_refs(target_va):
    hits = []
    pat = struct.pack("<I", target_va & 0xffffffff)
    for nm, va, sz, ro, rs in SEC:
        if nm not in (".text", ".rdata", ".data"):
            continue
        buf = BIN[ro:ro + rs]
        s = 0
        while True:
            i = buf.find(pat, s)
            if i < 0:
                break
            hits.append((nm, va + i))
            s = i + 1
    return hits

def ctx(rva, before=20, after=28):
    o = r2o(rva)
    return BIN[o - before:o + after].hex(" ")

def norm(v):
    """accept VA (>=IB) or RVA; return RVA"""
    v = int(v, 16) if isinstance(v, str) else v
    return v - IB if v >= IB else v

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "fn":
        rva = norm(sys.argv[2])
        ln = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x600
        st = find_fn_start(rva)
        print("== fn RVA %08x -> start %08x (%s) ==" % (rva, st, secname(st)))
        print(disasm(st, ln))
    elif cmd == "at":
        rva = norm(sys.argv[2])
        ln = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x200
        print("== at %08x len %x (%s) ==" % (rva, ln, secname(rva)))
        print(disasm(rva, ln))
    elif cmd == "xref":
        rva = int(sys.argv[2], 16)
        for nm, a in find_refs(IB + rva):
            print("%s %08x  ctx=%s" % (nm, a, ctx(a)))
    elif cmd == "xrefs":
        # multiple target rvas
        for arg in sys.argv[2:]:
            rva = norm(arg)
            print("== xref %08x ==" % rva)
            for nm, a in find_refs(IB + rva):
                print("   %s %08x  ctx=%s" % (nm, a, ctx(a)))
    elif cmd == "hex":
        rva = norm(sys.argv[2])
        ln = int(sys.argv[3], 16)
        o = r2o(rva)
        for i in range(0, ln, 16):
            chunk = BIN[o + i:o + i + 16]
            asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
            print("%08x  %-47s  %s" % (rva + i, chunk.hex(" "), asc))
    elif cmd == "iat":
        for va in sorted(IAT):
            print("%08x  %s" % (va, IAT[va]))

