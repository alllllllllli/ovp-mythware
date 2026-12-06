# -*- coding: utf-8 -*-
"""LibBaseTrans.dll disassembly / xref helper (pefile + capstone)."""
import sys, struct, re
import pefile
from capstone import *
from capstone.x86 import *

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\bin\LibBaseTrans.dll"
BIN = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [(s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress,
        max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

IAT = {}
for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
    dll = d.dll.decode("latin1").split(".")[0]
    for imp in d.imports:
        nm = imp.name.decode("latin1") if imp.name else "#%d" % imp.ordinal
        IAT[imp.address] = "%s!%s" % (dll, nm)

def r2o(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return ro + (rva - va)
    return None

def o2r(off):
    for nm, va, sz, ro, rs in SEC:
        if ro <= off < ro + rs:
            return va + (off - ro)
    return None

def read(rva, n):
    o = r2o(rva)
    return BIN[o:o + n] if o is not None else b""

def secname(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return nm
    return "?"

def cstr(rva, n=80):
    b = read(rva, n)
    z = b.find(b"\x00")
    if z >= 0:
        b = b[:z]
    try:
        return b.decode("latin1")
    except Exception:
        return ""

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

IMGSZ = pe.OPTIONAL_HEADER.SizeOfImage

def annot(ins):
    t = []
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_INVALID and op.mem.index == X86_REG_INVALID:
            va = op.mem.disp & 0xffffffff
            if va in IAT:
                t.append("-> " + IAT[va])
            elif IB <= va < IB + IMGSZ:
                s = cstr(va - IB)
                if s and all(32 <= ord(c) < 127 for c in s) and len(s) >= 3:
                    t.append('-> "%s"' % s)
        if op.type == X86_OP_IMM:
            v = op.imm & 0xffffffff
            if v in IAT:
                t.append("-> " + IAT[v])
            elif IB <= v < IB + IMGSZ:
                s = cstr(v - IB)
                if s and all(32 <= ord(c) < 127 for c in s) and len(s) >= 3:
                    t.append('-> "%s"' % s)
                else:
                    t.append("-> sub_%08x" % v)
    return ("   ; " + "; ".join(t)) if t else ""

def disasm(rva, n=None, stop_ret=False, maxins=None):
    o = r2o(rva)
    code = BIN[o:o + (n or 0x800)]
    cnt = 0
    for ins in md.disasm(code, IB + rva):
        print("  %08x (rva %06x)  %-22s %s%s" % (ins.address, ins.address - IB,
                                                  ins.mnemonic + " " + ins.op_str, "", annot(ins)))
        cnt += 1
        if stop_ret and ins.mnemonic in ("ret", "retn"):
            break
        if maxins and cnt >= maxins:
            break

def xref_imm(val):
    """find all dword occurrences of val in .text (2025 bytes alignment not required)."""
    res = []
    for i in range(0, len(BIN) - 4, 1):
        if struct.unpack_from("<I", BIN, i)[0] == val:
            rva = o2r(i)
            if rva is None:
                continue
            res.append(rva)
    return res

def near_code(rva, back=0x40):
    """print the instruction window around rva"""
    start = rva - back
    o = r2o(start)
    code = BIN[o:o + back + 0x20]
    for ins in md.disasm(code, IB + start):
        mark = "  <<<" if (ins.address - IB) == rva else ""
        print("  %08x (rva %06x)  %-22s %s%s%s" % (ins.address, ins.address - IB,
                                                   ins.mnemonic + " " + ins.op_str, "", annot(ins), mark))

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "d":
        for a in sys.argv[2:]:
            rva = int(a, 16)
            print("=== disasm rva %06x ===" % rva)
            disasm(rva, n=int(sys.argv[sys.argv.index(a) + 1], 0) if False else 0x400)
    elif cmd == "x":
        val = int(sys.argv[2], 0)
        print("imm 0x%08x ->" % val)
        for r in xref_imm(val):
            print("   rva %06x (%s) file off %06x" % (r, secname(r), r2o(r)))
    elif cmd == "ctx":
        rva = int(sys.argv[2], 0)
        near_code(rva)
    elif cmd == "s":
        # string search
        pat = sys.argv[2].encode()
        for m in re.finditer(re.escape(pat), BIN):
            print("off %06x rva %s %r" % (m.start(), ("%06x" % o2r(m.start())) if o2r(m.start()) else "-", BIN[max(0, m.start()-24):m.start()+len(pat)+24]))
