# -*- coding: utf-8 -*-
"""Step 1 recon: PE layout, imports, constant sweep for ANNO/multicast artifacts."""
import sys, struct, re, os
import pefile

PATH = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe"
pe = pefile.PE(PATH, fast_load=True)
pe.parse_data_directories(directories=[
    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
    pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_EXPORT'],
])

print("=== FILE ===")
print("path", PATH, "size", os.path.getsize(PATH))
print("machine %04x" % pe.FILE_HEADER.Machine, "timestamp", hex(pe.FILE_HEADER.TimeDateStamp))
print("ImageBase %08x" % pe.OPTIONAL_HEADER.ImageBase, "EntryPoint RVA %08x" % pe.OPTIONAL_HEADER.AddressOfEntryPoint)
print("SizeOfImage %08x" % pe.OPTIONAL_HEADER.SizeOfImage)
print("=== SECTIONS ===")
for s in pe.sections:
    print("%-9s VA=%08x VSize=%08x RawOff=%08x RawSize=%08x Ch=%08x" % (
        s.Name.rstrip(b"\x00").decode("latin1"), s.VirtualAddress, s.Misc_VirtualSize,
        s.PointerToRawData, s.SizeOfRawData, s.Characteristics))

print("=== IMPORTS (dll: count) ===")
dlls = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    name = d.dll.decode("latin1")
    fns = []
    for imp in d.imports:
        nm = imp.name.decode("latin1") if imp.name else "ord_%d" % imp.ordinal
        fns.append((nm, imp.address))
    dlls[name] = fns
    print("%-30s %d" % (name, len(fns)))

NET = ("WS2_32.dll", "ws2_32.dll", "WSOCK32.dll", "mswsock.dll", "MSWSOCK.dll")
print("=== NET IMPORTS (name -> IAT VA) ===")
for k in dlls:
    if k.lower() in [n.lower() for n in NET]:
        for nm, addr in dlls[k]:
            print("%-22s %-28s IAT=%08x" % (k, nm, addr))
