# -*- coding: utf-8 -*-
"""Context dumper: for an imm/addr site, print surrounding disassembly + code xrefs to an address."""
import sys, struct
sys.path.insert(0, r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures")
import re_lbt_dis as L

md = L.md
BIN = L.BIN
IB = L.IB

def window(rva, back=0x30, fwd=0x30):
    start = rva - back
    o = L.r2o(start)
    if o is None:
        print("  (bad rva)")
        return
    code = BIN[o:o + back + fwd]
    for ins in md.disasm(code, IB + start):
        mark = "   <<<" if (ins.address - IB) == rva else ""
        print("  %08x rva%06x  %-24s%s%s" % (ins.address, ins.address - IB,
                                             ins.mnemonic + " " + ins.op_str, L.annot(ins), mark))

def xref_addr(rva):
    """find dword IB+rva appearing in .text (address taken)."""
    v = IB + rva
    hits = []
    tv = [s for s in L.SEC if s[0] == ".text"][0]
    va = tv[1]; ro = tv[3]; rs = tv[4]
    for i in range(ro, ro + rs - 4):
        if struct.unpack_from("<I", BIN, i)[0] == v:
            hits.append(L.o2r(i))
    return hits

if __name__ == "__main__":
    if sys.argv[1] == "w":
        for a in sys.argv[2:]:
            rva = int(a, 16)
            print("=== window rva %06x (%s) ===" % (rva, L.secname(rva)))
            window(rva)
    elif sys.argv[1] == "xa":
        for a in sys.argv[2:]:
            rva = int(a, 16)
            print("=== xref to addr %08x (rva %06x) %r ===" % (IB + rva, rva, L.cstr(rva, 40)))
            for h in xref_addr(rva):
                print("   code rva %06x" % h)
                window(h, 0x24, 0x10)
