# -*- coding: utf-8 -*-
"""Find accesses to struct offsets of interest: scan for disp32 in modrm and show context."""
import sys, pefile
from capstone import *

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe"
BIN = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [(s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
        s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
for nm, va, sz, ro, rs in SEC:
    if nm == ".text":
        TRO, TVA, TSZ = ro, va, rs

def r2o(rva):
    for nm, va, sz, ro, rs in SEC:
        if va <= rva < va + sz:
            return ro + (rva - va)
    return None

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

off = int(sys.argv[1], 16)
lo = int(sys.argv[2], 16)
hi = int(sys.argv[3], 16)

# linear sweep over range, find writes/reads with displacement == off
code = BIN[r2o(lo):r2o(hi)]
insns = list(md.disasm(code, IB + lo))
for idx, ins in enumerate(insns):
    for op in ins.operands:
        if op.type == CS_OP_MEM and op.mem.disp == off and op.mem.base != 0:
            tag = ""
            if idx > 0:
                tag = "   (prev: %s %s)" % (insns[idx - 1].mnemonic, insns[idx - 1].op_str)
            print("%08x  %-8s %-34s %s" % (ins.address, ins.mnemonic, ins.op_str, tag))
            break

