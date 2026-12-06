import pefile, struct

p = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\TeacherMain.exe"
pe = pefile.PE(p, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
res = {}
for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
    tn = entry.name.string.decode(errors='replace') if entry.name else entry.struct.Id
    for e2 in entry.directory.entries:
        for e3 in e2.directory.entries:
            res[(str(tn), e2.id)] = (e3.data.struct.OffsetToData, e3.data.struct.Size)

print("=== TOOLBAR (type 241) ===")
for (tn, rid), (off, size) in sorted(res.items(), key=lambda x: (x[0][0], x[0][1] or 0)):
    if tn != '241':
        continue
    d = pe.get_data(off, size)
    ver, w, h = struct.unpack_from('<HHH', d, 0)
    pos = 6
    ids = []
    while pos + 1 < len(d):
        v = struct.unpack_from('<H', d, pos)[0]
        pos += 2
        if v == 0:
            break
        ids.append(v)
    print(f"  toolbar {rid}: size={size} ver={ver} btnw={w} btnh={h} ids={ids}")

print("\n=== ACCELERATOR (type 9) ===")
for (tn, rid), (off, size) in sorted(res.items(), key=lambda x: (x[0][0], x[0][1] or 0)):
    if tn != '9':
        continue
    d = pe.get_data(off, size)
    n = size // 6
    print(f"  accel {rid}: {n} entries")
    for i in range(n):
        fv, key, cmd = struct.unpack_from('<HHH', d, i * 6)
        flag = []
        if fv & 1: flag.append('VIRTKEY')
        if fv & 2: flag.append('NOINVERT')
        if fv & 4: flag.append('SHIFT')
        if fv & 8: flag.append('CONTROL')
        if fv & 16: flag.append('ALT')
        print(f"    key=0x{key:02x} cmd=0x{cmd:04x}({cmd}) flags={','.join(flag)}")
