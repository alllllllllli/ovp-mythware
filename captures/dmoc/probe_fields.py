# -*- coding: utf-8 -*-
"""Final consolidated byte-fact probe for the DMOC template library.

Read-only: parses the JSON already extracted by extract_sources.py plus the
existing 450-byte signin fixture. Opens no sockets.
"""
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.join(HERE, "extracted")
WS = os.path.abspath(os.path.join(HERE, "..", ".."))
VOLATILE = [(0x0C, 0x1C), (0x20, 0x24)]


def hexs(b):
    return " ".join("%02x" % x for x in b)


def load(tag):
    return json.load(open(os.path.join(EXT, "%s.json" % tag), encoding="utf-8"))


def dwords(b, lo, hi):
    out = []
    for o in range(lo, hi, 4):
        if o + 4 <= len(b):
            out.append((o, struct.unpack_from("<I", b, o)[0]))
    return out


def main():
    s1, s2, s3 = load("src1"), load("src2"), load("src3")
    P1 = {p["index"]: bytes.fromhex(p["hex"]) for p in s1["packs"]}
    P2 = {p["index"]: bytes.fromhex(p["hex"]) for p in s2["packs"]}
    G = {p["section"]: bytes.fromhex(p["hex"]) for p in s3["sections"] if p.get("hex")}
    gmap = {"Msg": "发送消息", "Cmd": "执行命令", "Reboot": "重启", "Shutdown": "关机"}
    role1 = {0: "Msg", 1: "Cmd", 2: "Reboot", 3: "Shutdown"}

    print("== A. Cmd tail dword map (0x370..end)")
    for nm, b in (("s2.Cmd", P2[1]), ("gist.Cmd", G["执行命令"])):
        print("  %-9s len=%d" % (nm, len(b)))
        for o, v in dwords(b, 0x370, len(b)):
            print("     0x%03x = 0x%08x" % (o, v))
        print("     trailing bytes 0x%03x..: %s" % (len(b) - 8, hexs(b[len(b) - 8:])))

    print("\n== B. Cmd masked diff s2 vs gist, excluding string windows")
    a, b = P2[1], G["执行命令"]
    excl = list(VOLATILE) + [(0x3C, 0x240)]
    bad = [i for i in range(min(len(a), len(b)))
           if not any(s <= i < e for s, e in excl) and a[i] != b[i]]
    print("  compared=%d diffs_outside_strings=%d -> %s"
          % (min(len(a), len(b)), len(bad), ["0x%03x" % x for x in bad]))

    print("\n== C. Reboot/Shutdown three-way masked diff")
    idx = {v: k for k, v in role1.items()}
    for role in ("Reboot", "Shutdown"):
        a, b, g = P1[idx[role]], P2[idx[role]], G[gmap[role]]
        for lbl, x, y in (("s1-vs-s2", a, b), ("s1-vs-gist", a, g), ("s2-vs-gist", b, g)):
            bad = [i for i in range(min(len(x), len(y)))
                   if not any(s <= i < e for s, e in VOLATILE) and x[i] != y[i]]
            print("  %-9s %-11s n=%3d diffs=%d %s"
                  % (role, lbl, min(len(x), len(y)), len(bad), ["0x%03x" % i for i in bad[:6]]))
        print()

    print("== D. string field bounds per template")
    for nm, b in (("s2.Msg", P2[0]), ("gist.Msg", G["发送消息"])):
        print("  %-9s 0x38.. = %s" % (nm, hexs(b[0x38:0x38 + 16])))
    print("  s2.Cmd 0x3C..0x78 = %s" % hexs(P2[1][0x3C:0x78]))
    print("  s1.Cmd 0x3C..0x78 = %s" % hexs(P1[1][0x3C:0x78]))
    print("  gist.Cmd 0x3C..0x78 = %s" % hexs(G["执行命令"][0x3C:0x78]))
    print("  s2.Cmd 0x23c..0x250 = %s" % hexs(P2[1][0x23C:0x250]))
    print("  gist.Cmd 0x23c..0x250 = %s" % hexs(G["执行命令"][0x23C:0x250]))
    print("  s1.Cmd 0x69..0x78 (name) = %s" % hexs(P1[1][0x69:0x78]))

    print("\n== E. header dwords of every template")
    rows = [("s1.Msg", P1[0]), ("s1.Cmd", P1[1]), ("s1.Reboot", P1[2]), ("s1.Shutdown", P1[3]),
            ("s2.Msg", P2[0]), ("s2.Cmd", P2[1]), ("s2.Reboot", P2[2]), ("s2.Shutdown", P2[3])]
    rows += [("gist." + k, v) for k, v in G.items()]
    print("  %-13s %5s %10s %10s %10s %6s %6s" % ("template", "len", "0x04", "0x08", "0x24", "0x2C", "0x30"))
    for nm, b in rows:
        le = lambda o: struct.unpack_from("<I", b, o)[0] if o + 4 <= len(b) else 0
        print("  %-13s %5d 0x%08x 0x%08x 0x%08x 0x%08x 0x%08x"
              % (nm, len(b), le(4), le(8), le(0x24), le(0x2C), le(0x30)))
    print("  %-13s %5s %10s %10s %10s %6s %6s" % ("template", "len", "0x34", "0x38", "0x28", "", ""))
    for nm, b in rows:
        le = lambda o: struct.unpack_from("<I", b, o)[0] if o + 4 <= len(b) else 0
        print("  %-13s %5d 0x%08x 0x%08x 0x%08x"
              % (nm, len(b), le(0x34), le(0x38), le(0x28)))

    print("\n== F. 450-byte signin fixture header")
    fp = os.path.join(WS, "captures", "fixture_signin_450.hex")
    txt = open(fp, encoding="utf-8", errors="replace").read()
    hx = re.findall(r"\b[0-9a-fA-F]{2}\b", txt)
    f = bytes(int(x, 16) for x in hx)
    if len(f) > 450:
        f = f[:450]
    print("  len=%d first32=%s" % (len(f), hexs(f[:32])))
    le = lambda o: struct.unpack_from("<I", f, o)[0]
    print("  tag=%r 0x04=0x%08x 0x08=%d (len-28=%d) 0x24=%d (len-41=%d) 0x34=0x%08x 0x38=0x%08x"
          % (f[:4], le(4), le(8), len(f) - 28, le(0x24), len(f) - 41, le(0x34), le(0x38)))
    print("  bytes 0x1C..0x38 = %s" % hexs(f[0x1C:0x38]))
    # where does the ASCII/wchar payload start
    print("  0x38..0x78 = %s" % hexs(f[0x38:0x78]))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
