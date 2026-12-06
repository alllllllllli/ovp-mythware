import pefile, re, struct, os

p = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\TeacherMain.exe"
pe = pefile.PE(p, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])

res = {}
for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
    tn = entry.name.string.decode(errors='replace') if entry.name else entry.struct.Id
    for e2 in entry.directory.entries:
        for e3 in e2.directory.entries:
            res[(tn, e2.id)] = (e3.data.struct.OffsetToData, e3.data.struct.Size)

out = []
for rid in (128, 32601):
    off, size = res[(4, rid)]
    data = pe.get_data(off, size)
    out.append(f"===== MENU id={rid} size={size}")
    txt = data.decode('utf-16-le', errors='replace')
    out.append(txt.replace('\x00', ''))

# search all MENU resources for IDS_SIGNIN / SIGN
out.append("===== search IDS_SIGNIN in all MENU resources")
for (tn, rid), (off, size) in res.items():
    if tn != 4:
        continue
    data = pe.get_data(off, size)
    txt = data.decode('utf-16-le', errors='replace')
    for kw in ('IDS_SIGN', 'SIGNIN', 'IDS_CHECK_PRESENT', 'SIGN_OUT'):
        if kw in txt:
            out.append(f"  menu {rid}: contains {kw}")

# ---- find SIDEBAR view ids & any toolbar with SIGNIN
out.append("===== DIALOG resources containing IDS_SIGNIN")
for (tn, rid), (off, size) in res.items():
    if tn != 5:
        continue
    data = pe.get_data(off, size)
    txt = data.decode('utf-16-le', errors='replace')
    if 'IDS_SIGN' in txt or 'SIGNIN' in txt.upper():
        out.append(f"  dialog {rid} size={size}")

open(r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\menu_dump.txt", 'w', encoding='utf-8').write('\n'.join(out))
print("ok", len(out))
