# -*- coding: utf-8 -*-
"""Search .text for imm32 value with context, annotate nearby IAT."""
import sys, struct, pefile
from capstone import *

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe"
BIN = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [(s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
        s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TRO = TVA = TSZ = None
for nm, va, sz, ro, rs in SEC:
    if nm == ".text":
        TRO, TVA, TSZ = ro, va, rs

val = int(sys.argv[1], 16)
pat = struct.pack("<I", val)
buf = BIN[TRO:TRO + TSZ]
s = 0
n = 0
while True:
    i = buf.find(pat, s)
    if i < 0:
        break
    rva = TVA + i
    pre = buf[max(0, i - 3):i]
    print("  RVA %08x  pre=%s  ctx=%s" % (rva, pre.hex(" "), buf[i - 6:i + 10].hex(" ")))
    n += 1
    s = i + 1
    if n > 60:
        print("  ... truncated")
        break
print("total shown", n)
