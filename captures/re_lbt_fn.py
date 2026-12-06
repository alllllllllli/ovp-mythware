# -*- coding: utf-8 -*-
"""Dump named export functions bounded by next export address, with annot."""
import sys
sys.path.insert(0, r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures")
import pefile
import re_lbt_dis as L

pe = pefile.PE(L.PATH, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT']])
rows = sorted((e.address, (e.name or b'').decode('latin1')) for e in pe.DIRECTORY_ENTRY_EXPORT.symbols)
BOUND = {}
for i, (a, n) in enumerate(rows):
    nxt = rows[i + 1][0] if i + 1 < len(rows) else 0x24fb4
    BOUND.setdefault(a, (nxt, n))

def dump(rva, maxb=0x2600):
    nxt, name = BOUND.get(rva, (rva + 0x200, "?"))
    size = min(nxt - rva, maxb)
    print("\n===== %08x (rva %06x) size %04x  %s =====" % (L.IB + rva, rva, size, name))
    L.disasm(rva, n=size)

if __name__ == "__main__":
    for a in sys.argv[1:]:
        dump(int(a, 16))
