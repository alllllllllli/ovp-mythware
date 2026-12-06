# -*- coding: utf-8 -*-
"""Scan all dotted-quad literals (ASCII + UTF-16) in the image."""
import re, pefile

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe"
BIN = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=True)
SEC = [(s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
        s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def o2r(off):
    for nm, va, sz, ro, rs in SEC:
        if ro <= off < ro + rs and off - ro < sz:
            return va + (off - ro), nm
    return None, None

print("=== ASCII dotted quads ===")
for m in re.finditer(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", BIN):
    r, sec = o2r(m.start())
    if r is None:
        continue
    print("  %08x %-7s %r" % (r, sec, m.group()))

print("\n=== UTF-16LE dotted quads ===")
for m in re.finditer(rb"(?:(?:[\d])\x00){1,3}(?:\x2e\x00(?:(?:[\d])\x00){1,3}){3}", BIN):
    r, sec = o2r(m.start())
    if r is None:
        continue
    for mm in re.finditer(rb"(?:(?:[\d])\x00)+(?:\x2e\x00(?:(?:[\d])\x00)+){3}", m.group()):
        print("  %08x %-7s %r" % (r, sec, m.group().decode("utf-16-le", "ignore")))
        break
