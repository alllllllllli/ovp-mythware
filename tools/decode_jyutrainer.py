#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Decode the JiYuTrainer JyUdpAttack.h dump (which got saved as space/,-separated
decimal byte codes of the C source) and pull out the basePack[4] arrays."""
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "src"
RAW = SRC / "_jyutrainer_JyUdpAttack.h"


def main():
    txt = RAW.read_text(encoding="utf-8", errors="replace")
    nums = [int(x) for x in re.findall(r"\b(\d{1,3})\b", txt)]
    src = bytes(n for n in nums if 0 <= n <= 255).decode("latin-1")
    (SRC / "_jyutrainer_JyUdpAttack.decoded.h").write_text(src, encoding="utf-8")

    # isolate basePack = { {..}, {..}, {..}, {..} };
    m = re.search(r"basePack\[4\]\[PACK_BUFFER_SIZE\]\s*=\s*\{", src)
    if not m:
        raise SystemExit("basePack not found")
    start = m.end() - 1
    depth = 0
    end = None
    for i in range(start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                end = i
                break
    block = src[start:end + 1]
    # outer braces are per-initializer
    groups = re.findall(r"\{([^{}]*)\}", block)
    print("initializers:", len(groups))
    out = {}
    for idx, g in enumerate(groups):
        vals = [int(v, 16) for v in re.findall(r"0x([0-9a-fA-F]{1,2})", g)]
        # trailing padding zeros of the C array initializer are part of it
        b = bytes(vals)
        print("  [%d] len=%d head=%s lenfield=%d" % (
            idx, len(b), b[:4].decode("latin-1", "replace"),
            int.from_bytes(b[8:12], "little") if len(b) >= 12 else -1))
        out[idx] = b.hex()
    (SRC / "jyutrainer_templates.json").write_text(json.dumps(out, indent=2), encoding="utf-8")

    # structural detail of the command packet (index 1)
    b = bytes.fromhex(out[1])
    print("\n--- command packet detail (len %d) ---" % len(b))
    print("teacher ip @32:", ".".join(str(x) for x in b[32:36]))
    # print utf-16 strings in the body
    i = 56
    while i < len(b) - 1:
        # find runs of printable UTF-16LE
        j = i
        chars = []
        while j + 1 < len(b) and b[j + 1] == 0 and 32 <= b[j] < 127:
            chars.append(chr(b[j]))
            j += 2
        if chars:
            print("  utf16 str @0x%03X (%d): %r" % (i, len(chars), "".join(chars)))
            i = j
        else:
            i += 2
    # non-zero map for the tail
    nz = [k for k in range(56, len(b)) if b[k] != 0]
    print("  nonzero bytes from 56:", nz[:8], "..." if len(nz) > 8 else "", " count=", len(nz))
    # first zero run after the last string
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
