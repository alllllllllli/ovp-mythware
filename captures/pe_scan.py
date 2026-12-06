import pefile, re, sys, os

paths = {
    'Teacher': r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\TeacherMain.exe",
    'Student': r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe",
}

out = []
for name, p in paths.items():
    pe = pefile.PE(p, fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
    out.append("=" * 70)
    out.append(f"{name}: {p}")
    if not hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
        out.append("  no resource directory")
        continue
    types = {}
    for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        tn = entry.name.string.decode(errors='replace') if entry.name else entry.struct.Id
        names = []
        for e2 in entry.directory.entries:
            for e3 in e2.directory.entries:
                names.append((e2.id, e3.data.struct.OffsetToData, e3.data.struct.Size))
        types[tn] = names
    for tn, items in types.items():
        out.append(f"  type {tn}: {len(items)} entries")
    # MENU = 4
    for tn in (4, 'MENU'):
        if tn in types:
            for rid, off, size in types[tn]:
                out.append(f"  --- MENU resource id={rid} off=0x{off:x} size={size}")
                out.append(f"      {pe.get_data(off, min(size, 700))[:700].hex()}")
    # STRING = 6
    if 6 in types:
        out.append(f"  --- STRING resources: {len(types[6])} blocks")
    # DIALOG = 5
    if 5 in types:
        out.append(f"  --- DIALOG resources: {len(types[5])} blocks ids={[i[0] for i in types[5]][:60]}")
    # VERSION
    if 16 in types:
        out.append(f"  --- VERSION: {len(types[16])}")

# raw search for 4-letter tags in binary
raw = open(paths['Teacher'], 'rb').read()
tags = [b'CANC', b'OONC', b'SRNT', b'LANT', b'DENT', b'SIGN', b'RLLC', b'SRVC', b'CLAS', b'STUD']
out.append("=" * 70)
out.append("tag occurrences in TeacherMain.exe:")
for tg in tags:
    idx = [m.start() for m in re.finditer(re.escape(tg), raw)]
    out.append(f"  {tg.decode()}: {len(idx)} at {[hex(i) for i in idx[:8]]}")

# find all 4-byte uppercase ASCII sequences that look like tags
tags4 = set()
for m in re.finditer(rb'[A-Z]{4}', raw):
    tags4.add(m.group())
out.append(f"distinct 4-uppercase sequences: {len(tags4)}")
out.append("  sample: " + ' '.join(sorted(x.decode() for x in list(tags4)[:120])))

open(r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\pe_dump.txt", 'w', encoding='utf-8').write('\n'.join(out))
print('ok')
