# -*- coding: utf-8 -*-
"""Field-level analysis of the extracted DMOC templates. Read-only, no sockets.

Prints:
  - full hex of each 128-byte JiYuTrainer fragment
  - where UTF-16LE strings start/stop in each template (run scanner)
  - the gist Cmd tail bytes
  - three-way agreement matrix for the four roles
  - the signin frame (DMOC 0x1B/6) relationship check against fixture_signin_450.hex
"""
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.join(HERE, "extracted")
WS = os.path.abspath(os.path.join(HERE, "..", ".."))


def load(tag):
    return json.load(open(os.path.join(EXT, "%s.json" % tag), encoding="utf-8"))


def hexs(b):
    return " ".join("%02x" % x for x in b)


def wstr_runs(b, min_len=2):
    """Find runs of printable UTF-16LE wchars (>= min_len chars) ending in 00 00."""
    out = []
    i = 0
    n = len(b)
    while i + 1 < n:
        s = i
        chars = []
        while i + 1 < n:
            cp = b[i] | (b[i + 1] << 8)
            if 0x20 <= cp <= 0xFFEF and chr(cp).isprintable():
                chars.append(chr(cp))
                i += 2
            else:
                break
        if len(chars) >= min_len:
            out.append({"off": s, "off_hex": "0x%03x" % s,
                        "nchars": len(chars), "text": "".join(chars)})
        else:
            i = s + 2 if i == s else i
    return out


def main():
    s1, s2, s3 = load("src1"), load("src2"), load("src3")
    P1 = {p["index"]: bytes.fromhex(p["hex"]) for p in s1["packs"]}
    P2 = {p["index"]: bytes.fromhex(p["hex"]) for p in s2["packs"]}
    G = {p["section"]: bytes.fromhex(p["hex"]) for p in s3["sections"] if p.get("hex")}

    role1 = {0: "Msg", 1: "Cmd", 2: "Reboot", 3: "Shutdown"}
    print("#" * 78)
    print("# 1. JiYuTrainer full 128-byte fragments")
    for i in range(4):
        b = P1[i]
        print("\n%s  len=%d" % (role1[i], len(b)))
        for o in range(0, 128, 16):
            print("  %04x  %s" % (o, hexs(b[o:o + 16])))

    print("\n" + "#" * 78)
    print("# 2. UTF-16LE printable runs (>=2 chars) in each template head")
    for nm, b in (("s1.Msg", P1[0]), ("s1.Cmd", P1[1]), ("s1.Reboot", P1[2]), ("s1.Shutdown", P1[3]),
                  ("s2.Msg", P2[0]), ("s2.Cmd", P2[1]),
                  ("gist.Msg", G["发送消息"]), ("gist.Cmd", G["执行命令"])):
        runs = wstr_runs(b)
        print("\n%-12s %s" % (nm, [(r["off_hex"], r["text"]) for r in runs]))

    print("\n" + "#" * 78)
    print("# 3. gist Cmd tail (last 24 bytes) and src2 Cmd tail")
    for nm, b in (("gist.Cmd", G["执行命令"]), ("s2.Cmd", P2[1])):
        print("%-10s tail@0x%03x: %s" % (nm, len(b) - 24, hexs(b[-24:])))
        print("%-10s 0x230..: %s" % (nm, hexs(b[0x230:0x250])))
    print("gist.Msg 0x30..0x60: %s" % hexs(G["发送消息"][0x30:0x60]))
    print("s2.Msg   0x30..0x60: %s" % hexs(P2[0][0x30:0x60]))
    print("s1.Msg   0x30..0x60: %s" % hexs(P1[0][0x30:0x60]))

    print("\n" + "#" * 78)
    print("# 4. role -> (len, 0x34 function word, 0x38 word) ")
    rows = []
    for role, b in (("Msg", P2[0]), ("Cmd", P2[1]), ("Reboot", P2[2]), ("Shutdown", P2[3])):
        rows.append((role, len(b), struct.unpack_from("<I", b, 0x34)[0],
                     struct.unpack_from("<I", b, 0x38)[0]))
    for role, ln, f34, f38 in rows:
        print("  %-9s len=%3d 0x34=0x%08x 0x38=0x%08x" % (role, ln, f34, f38))
    for sec in ("发送消息", "执行命令", "重启", "关机", "关闭应用程序", "设置登录模式"):
        b = G[sec]
        print("  gist %-6s len=%3d 0x34=0x%08x 0x38=0x%08x 0x2C=0x%08x"
              % (sec, len(b), struct.unpack_from("<I", b, 0x34)[0],
                 struct.unpack_from("<I", b, 0x38)[0], struct.unpack_from("<I", b, 0x2C)[0]))

    print("\n" + "#" * 78)
    print("# 5. three-way agreement, masking the volatile fields")
    volatile = [(0x0C, 0x1C), (0x20, 0x24)]  # GUID, teacher IPv4
    gmap = {"Msg": "发送消息", "Cmd": "执行命令", "Reboot": "重启", "Shutdown": "关机"}

    def masked_eq(a, b, n, extra=()):
        bad = []
        for i in range(n):
            if any(s <= i < e for s, e in list(volatile) + list(extra)):
                continue
            if a[i] != b[i]:
                bad.append(i)
        return bad

    for role in ("Msg", "Cmd", "Reboot", "Shutdown"):
        a, b, g = P1[role], P2[role], G[gmap[role]]
        n1 = min(len(a), len(b))
        n2 = min(len(a), len(g))
        d12 = masked_eq(a, b, n1)
        d13 = masked_eq(a, g, n2)
        d23 = masked_eq(b, g, min(len(b), len(g)))
        print("  %-9s src1-vs-src2(masked, first %d): %d diff %s"
              % (role, n1, len(d12), ["0x%02x" % x for x in d12[:8]]))
        print("  %-9s src1-vs-gist(masked, first %d): %d diff %s"
              % (role, n2, len(d13), ["0x%02x" % x for x in d13[:8]]))
        print("  %-9s src2-vs-gist(masked, first %d): %d diff %s"
              % (role, min(len(b), len(g)), len(d23), ["0x%02x" % x for x in d23[:8]]))
        print()

    print("#" * 78)
    print("# 6. signin frame fixture (450 B) header cross-check")
    fp = os.path.join(WS, "fixture_signin_450.hex")
    if os.path.exists(fp):
        raw = open(fp, encoding="utf-8", errors="replace").read()
        hx = re.findall(r"\b[0-9a-fA-F]{2}\b", raw)
        b = bytes(int(x, 16) for x in hx[:450])
        print("  fixture len=%d first32=%s" % (len(b), hexs(b[:32])))
        print("  tag=%r ver=0x%08x f08=%d total-28=%d f24=%d total-41=%d f34=0x%08x"
              % (b[:4], struct.unpack_from("<I", b, 4)[0], struct.unpack_from("<I", b, 8)[0],
                 len(b) - 28, struct.unpack_from("<I", b, 0x24)[0], len(b) - 41,
                 struct.unpack_from("<I", b, 0x34)[0]))
    else:
        print("  fixture_signin_450.hex not found")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
