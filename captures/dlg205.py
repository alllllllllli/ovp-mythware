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

off, size = res[('5', 205)]
data = pe.get_data(off, size)
print("dialog 205 raw len", len(data))
print(data[:200].hex(' '))

def parse_dlg(d):
    pos = 0
    ver = struct.unpack_from('<H', d, pos)[0]
    pos += 2
    if ver == 1:  # DLGTEMPLATE
        hdr = struct.unpack_from('<IIH', d, pos)  # style, exstyle, cdit
        style, exstyle, cdit = hdr
        pos += 10
        pos = skip_sz(d, pos)  # menu
        pos = skip_sz(d, pos)  # window class
        pos = skip_sz(d, pos)  # title
        if style & 0x40: pos += 2  # DS_SETFONT
        items = []
        for i in range(cdit):
            pos = (pos + 3) & ~3
            st, ex = struct.unpack_from('<II', d, pos); pos += 8
            x, y, cx, cy = struct.unpack_from('<hhhh', d, pos); pos += 8
            cid = struct.unpack_from('<I', d, pos)[0]; pos += 4
            pos = skip_sz(d, pos)   # class
            pos = skip_sz(d, pos)   # title
            extra = struct.unpack_from('<H', d, pos)[0]; pos += 2
            pos += extra
            items.append((cid, st, ex, x, y, cx, cy))
        return items
    return []

def skip_sz(d, pos):
    """skip a variable-length string"""
    if len(d) - pos < 2: return pos + 2
    w = struct.unpack_from('<H', d, pos)[0]
    if w == 0:
        return pos + 2
    if w == 0xFFFF:
        return pos + 4
    while pos + 1 < len(d):
        if d[pos] == 0 and d[pos+1] == 0:
            return pos + 2
        pos += 2
    return pos + 2

items = parse_dlg(data)
print("items:", len(items))
for it in items:
    print(f"  cid={it[0]} style=0x{it[1]:08x} rect={it[3]},{it[4]},{it[5]}x{it[6]}")
