# -*- coding: utf-8 -*-
"""Find vtable slots: search .rdata/.data for dwords holding a given code VA."""
import sys, struct, pefile

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe"
BIN = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
SEC = [(s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
        s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

def o2r(off):
    for nm, va, sz, ro, rs in SEC:
        if ro <= off < ro + rs and off - ro < sz:
            return va + (off - ro)
    return None

def norm(v):
    v = int(v, 16)
    return v - IB if v >= IB else v

for arg in sys.argv[1:]:
    rva = norm(arg)
    va = IB + rva
    pat = struct.pack("<I", va)
    print("== searching dword %08x (fn RVA %08x) ==" % (va, rva))
    s = 0
    while True:
        i = BIN.find(pat, s)
        if i < 0:
            break
        r = o2r(i)
        if r is not None:
            # print surrounding table of pointers
            o = i
            back = 0
            while back < 0x40:
                if o - 4 >= 0 and 0x00400000 <= struct.unpack("<I", BIN[o - 4:o])[0] < 0x00710000:
                    o -= 4
                    back += 4
                else:
                    break
            tbl = []
            q = o
            while True:
                v = struct.unpack("<I", BIN[q:q + 4])[0]
                if not (IB <= v < IB + 0x310000):
                    break
                tbl.append(v)
                q += 4
                if len(tbl) > 24:
                    break
            print("   hit at %08x (table base %08x, slot %d)" % (r, o2r(o), (i - o) // 4))
            for k, v in enumerate(tbl):
                print("      +%02x  %08x" % (k * 4, v))
        s = i + 1
