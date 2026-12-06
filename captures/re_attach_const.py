# -*- coding: utf-8 -*-
"""Step 2: constant sweep - multicast IPs, ports, protocol tags inside StudentMain.exe"""
import pefile, struct, re, os

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe"
data = open(PATH, "rb").read()
pe = pefile.PE(PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase

secs = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("latin1")
    secs.append((nm, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))

def rva_of(off):
    for nm, va, vsz, ro, rs in secs:
        if ro <= off < ro + rs:
            return nm, va + (off - ro)
    return None, None

def sec_of_rva(rva):
    for nm, va, vsz, ro, rs in secs:
        if va <= rva < va + max(vsz, rs):
            return nm, ro + (rva - va)
    return None, None

def hexdump(b):
    return b.hex(" ")

PATTERNS = {
    # multicast groups
    "225.2.2.1 netorder":   bytes.fromhex("E1 02 02 01"),
    "225.2.2.1 inet_addr":  bytes.fromhex("01 02 02 E1"),
    "224.50.50.42 netorder":bytes.fromhex("E0 32 32 2A"),
    "224.50.50.42 inetaddr":bytes.fromhex("2A 32 32 E0"),
    # ports (already network order in sockaddr)
    "port 5512 htons":      bytes.fromhex("88 15"),
    "port 4705 htons":      bytes.fromhex("61 12"),
    "port 4809 htons":      bytes.fromhex("C9 12"),
    # dword ports
    "5512 dword":           struct.pack("<I", 5512),
    "4705 dword":           struct.pack("<I", 4705),
    "4809 dword":           struct.pack("<I", 4809),
}

print("=== BYTE PATTERN HITS ===")
for label, pat in PATTERNS.items():
    hits = []
    start = 0
    while True:
        i = data.find(pat, start)
        if i < 0: break
        hits.append(i)
        start = i + 1
    if hits:
        print("\n[%s] pattern=%s  %d hits" % (label, hexdump(pat), len(hits)))
        for i in hits[:40]:
            nm, rva = rva_of(i)
            print("   off=%08x  %s RVA=%08x  ctx=%s" % (i, nm, rva, hexdump(data[max(0,i-8):i+12])))

print("\n=== ASCII TAG STRINGS ===")
for tag in [b"ANNO", b"MESS", b"DENT", b"SRNT", b"NIPQ", b"CANC", b"OONC", b"LANT"]:
    hits = []
    start = 0
    while True:
        i = data.find(tag, start)
        if i < 0: break
        hits.append(i)
        start = i + 1
    print("\n[%s] %d hits" % (tag.decode(), len(hits)))
    for i in hits[:20]:
        nm, rva = rva_of(i)
        print("   off=%08x %s RVA=%08x ctx=%s" % (i, nm, rva, hexdump(data[max(0,i-6):i+14])))

print("\n=== IP/PORT ASCII STRINGS ===")
for s in [b"225.2.2.1", b"224.50.50.42", b"5512", b"4705", b"4809", b"multicast", b"Multicast"]:
    for m in re.finditer(re.escape(s), data):
        nm, rva = rva_of(m.start())
        print("   %-14s off=%08x %s RVA=%08x ctx=%r" % (s.decode(), m.start(), nm, rva,
              data[max(0,m.start()-24):m.start()+32]))
