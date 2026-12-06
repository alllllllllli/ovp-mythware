import pefile, re, struct

p = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\TeacherResEx.dll"
pe = pefile.PE(p, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
res = {}
if hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
    for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        tn = entry.name.string.decode(errors='replace') if entry.name else entry.struct.Id
        for e2 in entry.directory.entries:
            for e3 in e2.directory.entries:
                res[(str(tn), e2.id)] = (e3.data.struct.OffsetToData, e3.data.struct.Size)

print("resource types:", sorted(set(k[0] for k in res)))
print("MENU ids:", [rid for (tn, rid) in res if tn == '4'])
print("DIALOG count:", len([1 for (tn, rid) in res if tn == '5']))

# dump menus and look for signin
out = []
for (tn, rid), (off, size) in sorted(res.items(), key=lambda x: (x[0][0], x[0][1] or 0)):
    if tn != '4':
        continue
    d = pe.get_data(off, size)
    txt = d.decode('utf-16-le', errors='replace').replace('\x00', '')
    out.append(f"=== MENU {rid} size={size}")
    out.append(txt)
    if 'IDS_SIGN' in txt or 'SIGNIN' in txt.upper():
        out.append("  *** CONTAINS SIGNIN ***")
open(r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\resex_menu.txt", 'w', encoding='utf-8').write('\n'.join(out))
print("wrote", len(out), "lines")

# Check dialogs for signin controls
for (tn, rid), (off, size) in sorted(res.items(), key=lambda x: (x[0][0], x[0][1] or 0)):
    if tn != '5':
        continue
    d = pe.get_data(off, size)
    txt = d.decode('utf-16-le', errors='replace')
    ids = sorted(set(re.findall(r'IDS_[A-Z_0-9]+', txt)))
    if any('SIGN' in i or 'PRESENT' in i or 'BEGIN_TIME' in i for i in ids):
        print(f"  DIALOG {rid} size={size} ids={ids}")
