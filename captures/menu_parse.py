import pefile, struct, os

p = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\TeacherMain.exe"
pe = pefile.PE(p, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])

res = {}
for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
    tn = entry.name.string.decode(errors='replace') if entry.name else entry.struct.Id
    for e2 in entry.directory.entries:
        for e3 in e2.directory.entries:
            res[(tn, e2.id)] = (e3.data.struct.OffsetToData, e3.data.struct.Size)

MF_POPUP = 0x10
MF_SEPARATOR = 0x800

def parse_menu(data, off=0):
    """returns (items, next_off); items = list of (flags, id, text)"""
    pos = off
    if len(data) - pos < 4:
        return [], pos
    ver, hsize, ctx = struct.unpack_from('<HHI', data, pos)
    pos += 4 + max(0, hsize - 4) if hsize >= 4 else 4
    items = []
    while True:
        if len(data) - pos < 4:
            break
        flags = struct.unpack_from('<H', data, pos)[0]
        if flags & MF_POPUP:
            mid = struct.unpack_from('<I', data, pos + 2)[0]
            pos += 6
        else:
            mid = struct.unpack_from('<H', data, pos + 2)[0]
            pos += 4
        # read null-terminated UTF-16 string
        start = pos
        while pos + 1 < len(data):
            if data[pos] == 0 and data[pos + 1] == 0:
                break
            pos += 2
        raw = data[start:pos]
        text = raw.decode('utf-16-le', errors='replace')
        pos += 2
        # align to 4
        if (pos - off) % 4:
            pos += 4 - ((pos - off) % 4)
        items.append((flags, mid, text))
        if flags == 0 and mid == 0 and text == '':
            break
        if len(items) > 4000:
            break
    return items, pos

def walk(data, start, end, depth, out, prefix=''):
    """walk raw bytes containing sequential popup menus (recursively stored inline)"""
    pass

out = []
off, size = res[(4, 128)]
data = pe.get_data(off, size)
items, _ = parse_menu(data, 0)
out.append(f"=== top menu id=128: {len(items)} items")
for i, (fl, mid, txt) in enumerate(items):
    out.append(f"  [{i}] flags=0x{fl:04x} id={mid} text=[{txt}]")

off2, size2 = res[(4, 32601)]
d2 = pe.get_data(off2, size2)
items2, _ = parse_menu(d2, 0)
out.append(f"=== menu id=32601: {len(items2)} items")
for i, (fl, mid, txt) in enumerate(items2):
    out.append(f"  [{i}] flags=0x{fl:04x} id={mid} text=[{txt}]")

open(r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\menu_parsed.txt", 'w', encoding='utf-8').write('\n'.join(out))
print("ok")
