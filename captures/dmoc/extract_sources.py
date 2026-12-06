# -*- coding: utf-8 -*-
"""Extract Mythware DMOC packet templates from the three fetched sources.

Sources (already downloaded by fetch_sources.py):
  raw/src1_JyUdpAttack.h        imengyu/JiYuTrainer  basePack[4][128]  (GBK)
  raw/src2_Jiyu_udp_attack.py   ht0Ruial/Jiyu_udp_attack  store[2]
  raw/src3_gist.json            dotcubecn gist, markdown hexdumps

Writes one JSON per source into raw/, plus a combined extraction summary and a
full byte-level diff report. Nothing here opens a socket.
"""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "raw")
OUT = os.path.join(HERE, "extracted")
os.makedirs(OUT, exist_ok=True)

HEX = re.compile(r"0x([0-9a-fA-F]{2})")


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def hexs(b, sep=" "):
    return sep.join("%02x" % x for x in b)


def bracket_scan(text, start_idx, open_ch="{", close_ch="}"):
    """Return the substring of the balanced {...} block beginning at start_idx."""
    depth = 0
    for i in range(start_idx, len(text)):
        c = text[i]
        if c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return text[start_idx:i + 1]
    raise ValueError("unbalanced block at %d" % start_idx)


# ---------------------------------------------------------------- source 1
def extract_src1(path):
    raw = open(path, "rb").read()
    text = raw.decode("gbk")
    i = text.index("basePack[4][PACK_BUFFER_SIZE] = {")
    body_start = text.index("{", i)
    block = bracket_scan(text, body_start)
    # inner groups: the four {...} inside block[1:-1]
    inner = block[1:-1]
    groups = []
    pos = 0
    while True:
        s = inner.find("{", pos)
        if s < 0:
            break
        g = bracket_scan(inner, s)
        groups.append(g)
        pos = s + len(g)
    packs = []
    for g in groups:
        packs.append(bytes(int(h, 16) for h in HEX.findall(g)))
    macro = {}
    for name, idx in re.findall(r"#define\s+(BASE_PACK_\w+)\s+(\d+)", text):
        macro[name] = int(idx)
    decl = re.search(r"#define\s+PACK_BUFFER_SIZE\s+(\d+)", text)
    return {
        "source": "imengyu/JiYuTrainer JiYuTrainer/JyUdpAttack.h",
        "url": "https://raw.githubusercontent.com/imengyu/JiYuTrainer/HEAD/JiYuTrainer/JyUdpAttack.h",
        "file_sha256": sha256(raw),
        "declared_pack_buffer_size": int(decl.group(1)) if decl else None,
        "macros": macro,
        "note": "basePack 只保存每段前 PACK_BUFFER_SIZE(=128) 字节；其余字节在 C 里被零初始化，源码未给出。",
        "packs": [{"index": n, "len": len(p), "hex": hexs(p)} for n, p in enumerate(packs)],
    }


# ---------------------------------------------------------------- source 2
def extract_src2(path):
    raw = open(path, "rb").read()
    text = raw.decode("utf-8", "replace")
    i = text.index("store = [")
    body_start = text.index("[", i)
    block = bracket_scan(text, body_start, "[", "]")
    inner = block[1:-1]
    groups, pos = [], 0
    while True:
        s = inner.find("[", pos)
        if s < 0:
            break
        g = bracket_scan(inner, s, "[", "]")
        groups.append(g)
        pos = s + len(g)
    packs = [bytes(int(h, 16) for h in HEX.findall(g)) for g in groups]
    # where the script writes the user string
    writes = []
    for m in re.finditer(r"store\[(\d+)\]\[(\d+)\s*\+\s*i\]", text):
        writes.append({"store_index": int(m.group(1)), "base_offset": int(m.group(2))})
    for m in re.finditer(r"store\[(\d+)\]\[(\d+)\]", text):
        writes.append({"store_index": int(m.group(1)), "base_offset": int(m.group(2))})
    uniq = []
    for w in writes:
        if w not in uniq:
            uniq.append(w)
    return {
        "source": "ht0Ruial/Jiyu_udp_attack Jiyu_udp_attack.py",
        "url": "https://raw.githubusercontent.com/ht0Ruial/Jiyu_udp_attack/HEAD/Jiyu_udp_attack.py",
        "file_sha256": sha256(raw),
        "writes": uniq,
        "packs": [{"index": n, "len": len(p), "hex": hexs(p)} for n, p in enumerate(packs)],
    }


# ---------------------------------------------------------------- source 3
DUMP_LINE = re.compile(r"^([0-9a-fA-F]{4})\s+((?:[0-9a-fA-F]{2}\s*)+)$")


def parse_hexdump(lines):
    """Parse `0000   44 4d ...` rows into bytes. Returns (bytes, gaps)."""
    buf = bytearray()
    gaps = []
    for ln in lines:
        m = DUMP_LINE.match(ln.strip())
        if not m:
            continue
        off = int(m.group(1), 16)
        toks = m.group(2).split()
        if off != len(buf):
            gaps.append({"expected_off": len(buf), "found_off": off})
            if off > len(buf):
                buf.extend(b"\x00" * (off - len(buf)))
        buf.extend(int(t, 16) for t in toks)
    return bytes(buf), gaps


def extract_src3(path):
    raw = open(path, "rb").read()
    doc = json.loads(raw.decode("utf-8"))
    fname = list(doc["files"])[0]
    md = doc["files"][fname]["content"]
    lines = md.splitlines()

    # section = "## " heading, then the first fenced block that looks like a hexdump
    sections = []
    cur = None
    for idx, ln in enumerate(lines):
        if ln.startswith("## "):
            if cur:
                sections.append(cur)
            cur = {"name": ln[3:].strip(), "lines": []}
        elif cur is not None:
            cur["lines"].append(ln)
    if cur:
        sections.append(cur)

    packs = []
    for sec in sections:
        blocks = []
        inside = False
        blk = []
        for ln in sec["lines"]:
            if ln.strip().startswith("```"):
                if inside:
                    blocks.append(blk)
                    blk = []
                inside = not inside
            elif inside:
                blk.append(ln)
        dump_block = None
        for b in blocks:
            if any(DUMP_LINE.match(x.strip()) for x in b):
                dump_block = b
                break
        ana = None
        for b in blocks:
            if b is not dump_block and any("#" in x for x in b):
                ana = b
        if dump_block is None:
            packs.append({"section": sec["name"], "hex": None, "reason": "no hexdump"})
            continue
        data, gaps = parse_hexdump(dump_block)
        packs.append({
            "section": sec["name"],
            "len": len(data),
            "gaps": gaps,
            "analyze_note": "\n".join(ana) if ana else None,
            "hex": hexs(data),
        })
    return {
        "source": "dotcubecn gist 57bdd9578f105f20009cc6fd2b64f4da (%s)" % fname,
        "url": "https://api.github.com/gists/57bdd9578f105f20009cc6fd2b64f4da",
        "file_sha256": sha256(raw),
        "gist_updated_at": doc.get("updated_at"),
        "gist_description": doc.get("description"),
        "sections": packs,
    }


# ---------------------------------------------------------------- diff
def diff_report(label, a_name, a, b_name, b):
    n = min(len(a), len(b))
    diffs = [i for i in range(n) if a[i] != b[i]]
    rows = []
    for i in diffs:
        rows.append({"off": "0x%04x" % i, "off_dec": i,
                     a_name: "%02x" % a[i], b_name: "%02x" % b[i]})
    return {
        "pair": [a_name, b_name],
        "label": label,
        "len_a": len(a),
        "len_b": len(b),
        "compared": n,
        "diff_count": len(diffs),
        "first_diff_off": ("0x%04x" % diffs[0]) if diffs else None,
        "diffs": rows,
    }


def describe_regions(a, b, n):
    """Group contiguous differing offsets into runs (offsets quoted in both)."""
    runs = []
    cur = None
    for i in range(n):
        if a[i] != b[i]:
            if cur and cur["end"] == i - 1:
                cur["end"] = i
            else:
                if cur:
                    runs.append(cur)
                cur = {"start": i, "end": i}
    if cur:
        runs.append(cur)
    for r in runs:
        r["start_hex"] = "0x%04x" % r["start"]
        r["end_hex"] = "0x%04x" % r["end"]
        r["length"] = r["end"] - r["start"] + 1
    return runs


def main():
    s1 = extract_src1(os.path.join(RAW, "src1_JyUdpAttack.h"))
    s2 = extract_src2(os.path.join(RAW, "src2_Jiyu_udp_attack.py"))
    s3 = extract_src3(os.path.join(RAW, "src3_gist.json"))

    for tag, obj in (("src1", s1), ("src2", s2), ("src3", s3)):
        with open(os.path.join(OUT, "%s.json" % tag), "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)

    print("=" * 78)
    print("SRC1 JiYuTrainer  PACK_BUFFER_SIZE=%s  macros=%s"
          % (s1["declared_pack_buffer_size"], s1["macros"]))
    for p in s1["packs"]:
        b = bytes.fromhex(p["hex"])
        print("  pack[%d] %s len=%3d first32=%s"
              % (p["index"], {v: k for k, v in s1["macros"].items()}.get(p["index"], "?"),
                 p["len"], hexs(b[:32])))

    print("=" * 78)
    print("SRC2 Jiyu_udp_attack  store writes=%s" % s2["writes"])
    for p in s2["packs"]:
        b = bytes.fromhex(p["hex"])
        print("  store[%d] len=%3d first32=%s" % (p["index"], p["len"], hexs(b[:32])))

    print("=" * 78)
    print("SRC3 gist sections")
    for p in s3["sections"]:
        if p.get("hex"):
            b = bytes.fromhex(p["hex"])
            print("  %-12s len=%3d gaps=%s first32=%s"
                  % (p["section"], p["len"], p["gaps"], hexs(b[:32])))
        else:
            print("  %-12s -- %s" % (p["section"], p.get("reason")))

    # ---- index the gist sections by role
    g = {p["section"]: bytes.fromhex(p["hex"]) for p in s3["sections"] if p.get("hex")}
    gmsg, gcmd = g["发送消息"], g["执行命令"]
    greb, gsd = g["重启"], g["关机"]
    gclose, glogon = g["关闭应用程序"], g["设置登录模式"]

    name1 = {0: "Msg", 1: "Cmd", 2: "Reboot", 3: "Shutdown"}
    p1 = {name1[p["index"]]: bytes.fromhex(p["hex"]) for p in s1["packs"]}
    p2 = {"Msg": bytes.fromhex(s2["packs"][0]["hex"]),
          "Cmd": bytes.fromhex(s2["packs"][1]["hex"])}

    diffs = []
    for nm in ("Msg", "Cmd"):
        a, b = p1[nm], p2[nm]
        n = min(len(a), len(b))
        d = diff_report("%s src1-vs-src2" % nm, "src1", a, "src2", b)
        d["regions"] = describe_regions(a, b, n)
        diffs.append(d)
        d2 = diff_report("%s src1-vs-gist" % nm, "src1", a, "gist", b if nm == "Cmd" else gmsg)
        d2["regions"] = describe_regions(a, gcmd if nm == "Cmd" else gmsg, min(len(a), len(gcmd if nm == "Cmd" else gmsg)))
        diffs.append(d2)

    for nm, gx in (("Msg", gmsg), ("Cmd", gcmd)):
        a, b = p2[nm], gx
        n = min(len(a), len(b))
        d = diff_report("%s src2-vs-gist" % nm, "src2", a, "gist", b)
        d["regions"] = describe_regions(a, b, n)
        diffs.append(d)

    # gist reboot/shutdown vs src1 first 128
    for nm, gx in (("Reboot", greb), ("Shutdown", gsd)):
        a, b = p1[nm], gx
        d = diff_report("%s src1-vs-gist" % nm, "src1", a, "gist", b)
        d["regions"] = describe_regions(a, b, min(len(a), len(b)))
        diffs.append(d)

    print("=" * 78)
    print("BYTE DIFFS")
    for d in diffs:
        print("-" * 74)
        print("%-26s len_a=%d len_b=%d compared=%d diffs=%d first=%s"
              % (d["label"], d["len_a"], d["len_b"], d["compared"],
                 d["diff_count"], d["first_diff_off"]))
        for r in d["regions"]:
            i = r["start"]
            print("    %s..%s  (%d B)  src1/src2=%s  gist=%s"
                  % (r["start_hex"], r["end_hex"], r["length"],
                     (d["diffs"][0][d["pair"][0]] if False else ""), ""))
        for row in d["diffs"]:
            print("      %s off=%d %s=%s %s=%s"
                  % (row["off"], row["off_dec"], d["pair"][0], row[d["pair"][0]],
                     d["pair"][1], row[d["pair"][1]]))

    # ---- field arithmetic probe
    print("=" * 78)
    print("FIELD ARITHMETIC  (total, 0x08, total-0x1C, 0x24, total-41, 0x34)")
    for nm, b in list(p1.items()) + [("gMsg", gmsg), ("gCmd", gcmd), ("gReboot", greb),
                                     ("gShutdown", gsd), ("gCloseApp", gclose),
                                     ("gLogonMode", glogon)]:
        le = lambda o: int.from_bytes(b[o:o + 4], "little")
        print("  %-11s total=%4d 0x08=%4d(t-28=%4d) 0x24=%4d(t-41=%4d) 0x28=%4d 0x34=0x%08x 0x38=0x%08x"
              % (nm, len(b), le(8), len(b) - 28, le(0x24), len(b) - 41, le(0x28), le(0x34), le(0x38)))

    with open(os.path.join(OUT, "diff_report.json"), "w", encoding="utf-8") as f:
        json.dump(diffs, f, ensure_ascii=False, indent=2)
    print("\nWROTE %s" % OUT)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
