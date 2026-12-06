#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Inject the extracted template hex into src/dmoc_send.ps1 placeholders and
re-write the file as UTF-8 **with BOM** + CRLF (PowerShell 5.1 requirement)."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent / "src"


def chunks(s, n=64):
    return "\n".join(s[i:i + n] for i in range(0, len(s), n))


def main():
    data = json.loads((SRC / "dmoc_templates.json").read_text(encoding="utf-8"))
    ps1 = SRC / "dmoc_send.ps1"
    text = ps1.read_text(encoding="utf-8")
    for key, ph in (("msg", "%%MSG_HEX%%"), ("exec", "%%EXEC_HEX%%")):
        if ph not in text:
            raise SystemExit("placeholder %s already replaced or missing" % ph)
        text = text.replace(ph, chunks(data[key]["hex"]))
    if "%%" in text:
        raise SystemExit("unreplaced placeholder remains")
    text = text.replace("\r\n", "\n").replace("\n", "\r\n")
    ps1.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
    print("wrote %s  bytes=%d  bom=%s" % (ps1, ps1.stat().st_size,
                                          ps1.read_bytes()[:3].hex()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
