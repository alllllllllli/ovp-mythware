"""Scan binaries for DMOC magic + RTTI class names containing Sign/Reg/Name."""
import struct, re, os

base = r"C:\Users\admin\AppData\Local\Temp\opencode\mythware-re\bin207"
files = [f for f in os.listdir(base) if f.lower().endswith((".exe", ".dll"))]

MAGICS = {
    b"DMOC": "DMOC",
    b"TRMC": "TRMC",
}

print("=== magic presence ===")
for fn in sorted(files):
    p = os.path.join(base, fn)
    d = open(p, "rb").read()
    hits = []
    for m, label in MAGICS.items():
        n = d.count(m)
        if n:
            hits.append(f"{label}x{n}@{[hex(i) for i in [d.find(m)]][0]}")
    if hits:
        print(f"  {fn:24} {', '.join(hits)}")

print("\n=== RTTI-ish class name strings (Sign/Reg) ===")
pat = re.compile(rb"\.[?A-Za-z0-9_]{0,3}?([A-Za-z0-9_]*?(?:Sign|Reg|Name|Guest|Attend)[A-Za-z0-9_]*)@@")
for fn in sorted(files):
    p = os.path.join(base, fn)
    d = open(p, "rb").read()
    names = set()
    for m in re.finditer(rb"[A-Za-z0-9_]{4,64}", d):
        s = m.group(0)
        if any(k in s for k in (b"Signin", b"SignIn", b"SignOut", b"Register", b"Guest", b"Attend", b"Checkin")):
            names.add(s.decode("ascii", "replace"))
    if names:
        print(f"  {fn}:")
        for n in sorted(names):
            print(f"     {n}")
