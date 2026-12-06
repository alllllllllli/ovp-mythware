#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Programmatically extract the two DMOC byte templates from the upstream
Jiyu_udp_attack.py source, so nothing is hand-copied.

Outputs:
  src/dmoc_templates.json   -- hex + sha256 + length + structural offsets
  stdout                    -- summary table used while building dmoc_send.ps1
"""
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "src"
UPSTREAM = SRC / "_upstream_Jiyu_udp_attack.py"
OUT_JSON = SRC / "dmoc_templates.json"


def extract(path: Path):
    raw = path.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    m = re.search(r"^store\s*=\s*\[", text, re.M)
    if not m:
        raise SystemExit("store = [ not found")
    # bracket-match from m.end()-1 to find the whole outer list
    start = m.end() - 1
    depth = 0
    end = None
    for i in range(start, len(text)):
        c = text[i]
        if c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                end = i + 1
                break
    if end is None:
        raise SystemExit("unbalanced brackets")
    block = text[start:end]
    groups = re.findall(r"\[([^\[\]]*)\]", block)
    arrays = []
    for g in groups:
        nums = []
        for tok in re.findall(r"0x[0-9a-fA-F]{1,2}|\b\d{1,3}\b", g):
            v = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
            if not 0 <= v <= 0xFF:
                raise SystemExit("byte out of range: %r" % tok)
            nums.append(v)
        arrays.append(bytes(nums))
    return arrays


def summarize(name, b, string_off):
    h = hashlib.sha256(b).hexdigest()
    return {
        "name": name,
        "length": len(b),
        "sha256": h,
        "hex": b.hex(),
        "len_field_le_at8": int.from_bytes(b[8:12], "little"),
        "teacher_ip_off32": ".".join(str(x) for x in b[32:36]),
        "u32_at28_le": int.from_bytes(b[28:32], "little"),
        "u32_at36_le": int.from_bytes(b[36:40], "little"),
        "u32_at40_le": int.from_bytes(b[40:44], "little"),
        "u32_at44_le": int.from_bytes(b[44:48], "little"),
        "u32_at52_le": int.from_bytes(b[52:56], "little"),
        "string_off": string_off,
    }


def main():
    arrays = extract(UPSTREAM)
    if len(arrays) < 2:
        raise SystemExit("expected >=2 arrays, got %d" % len(arrays))
    msg, exe = arrays[0], arrays[1]
    info = {
        "source": UPSTREAM.name,
        "source_sha256": hashlib.sha256(UPSTREAM.read_bytes()).hexdigest(),
        "arrays_found": len(arrays),
        "msg": summarize("msg", msg, 56),
        "exec": summarize("exec", exe, 578),
    }
    OUT_JSON.write_text(json.dumps(info, indent=2), encoding="utf-8")
    print("arrays_found        =", len(arrays))
    for k in ("msg", "exec"):
        d = info[k]
        print("--- %s ---" % k)
        for f in ("length", "sha256", "len_field_le_at8", "u32_at28_le",
                  "u32_at36_le", "u32_at40_le", "u32_at44_le", "u32_at52_le",
                  "teacher_ip_off32", "string_off"):
            v = d[f]
            if isinstance(v, int) and f.startswith("u32"):
                print("  %-18s %d (0x%08x)" % (f, v, v))
            else:
                print("  %-18s %s" % (f, v))
        b = bytes.fromhex(d["hex"])
        tail = b[-16:]
        print("  tail16             ", tail.hex())
        # find non-zero bytes after the string region start
        so = d["string_off"]
        nz = [i for i in range(so, len(b)) if b[i] != 0]
        print("  nonzero after str  ", (nz[:12] if nz else "none"),
              "first_tail_group_start=", (nz[0] if nz else None))
        # contiguous zero run available for the string
        run = 0
        i = so
        while i < len(b) and b[i] == 0:
            run += 1
            i += 1
        print("  zero_run_from_str  %d bytes (%d UTF-16 chars)" % (run, run // 2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
