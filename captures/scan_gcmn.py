import struct, re, os

base = r"C:\Users\admin\AppData\Local\Temp\opencode\mythware-re\bin207"
for fn in ["LibBaseTrans.dll", "LibGroup.dll", "LibElcBaseUI.dll", "StudentMain.exe", "TeacherMain.exe"]:
    p = os.path.join(base, fn)
    if not os.path.exists(p):
        print(fn, "MISSING")
        continue
    d = open(p, "rb").read()
    for val, label in [(0x4E4D4347, "GCMN"), (0x4E4D4F43, "COMN")]:
        pat = struct.pack("<I", val)
        idx = [m.start() for m in re.finditer(re.escape(pat), d)]
        if idx:
            print(fn, label, "dword:", [hex(i) for i in idx][:20])
    for pat2 in [b"GCMN", b"COMN"]:
        idx2 = [m.start() for m in re.finditer(re.escape(pat2), d)]
        if idx2:
            print(fn, pat2.decode(), "ascii:", [hex(i) for i in idx2][:20])
