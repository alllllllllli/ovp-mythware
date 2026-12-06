import re, sys, collections

for path in [r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\TeacherMain.exe",
             r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\StudentMain.exe"]:
    data = open(path, 'rb').read()
    print("="*80)
    print(path, len(data))
    # find ASCII strings
    strs = [(m.start(), m.group().decode('latin1')) for m in re.finditer(rb'[\x20-\x7e]{4,}', data)]
    print("ascii strings:", len(strs))
    # opcodes seen in capture
    opcodes = ['CANC', '00NC', 'SRNT', 'LANT', 'DENT']
    for op in opcodes:
        hits = [o for o in strs if o[1] == op]
        if hits:
            print(f"opcode {op}: file offsets {[hex(h[0]) for h in hits]}")
            for off, s in hits:
                # dump nearby strings
                near = [(h[0], h[1]) for h in strs if abs(h[0]-off) < 2600]
                print("   context:", [x[1][:40] for x in near][:40])
        else:
            print(f"opcode {op}: not found as standalone string")
    # find signin-ish strings
    for kw in ['SIGN', 'Sign', 'sign']:
        hits = [o for o in strs if kw in o[1]]
        print(f"--- strings containing {kw}: {len(hits)}")
        for off, s in hits[:25]:
            print("   ", hex(off), repr(s[:90]))
