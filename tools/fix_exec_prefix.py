#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fix: the exec template already carries a literal '/c ' at 0x23C..0x241, so the
split-layout field wipe must stop at 0x23C instead of eating the prefix."""
import sys
from pathlib import Path

PS1 = Path(__file__).resolve().parent.parent / "src" / "dmoc_send.ps1"

OLD_A = "$script:OFF_EXEC_NAME  = 108     # 0x6C  split layout: program name"
NEW_A = ("$script:OFF_EXEC_NAME  = 108     # 0x6C  split layout: program name\n"
         "$script:OFF_EXEC_PREFIX = 572    # 0x23C the template already holds '/c ' here")

OLD_B = """        for ($i = $script:OFF_EXEC_PATH; $i -lt $script:OFF_EXEC_STR; $i++) { $bytes[$i] = 0 }"""
NEW_B = """        for ($i = $script:OFF_EXEC_PATH; $i -lt $script:OFF_EXEC_PREFIX; $i++) { $bytes[$i] = 0 }"""


def main():
    text = PS1.read_bytes().decode("utf-8-sig").replace("\r\n", "\n")
    for old, new in ((OLD_A, NEW_A), (OLD_B, NEW_B)):
        if old not in text:
            raise SystemExit("anchor missing: " + old[:60])
        text = text.replace(old, new, 1)
    text = text.replace("\n", "\r\n")
    PS1.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
    print("fixed %s bytes=%d" % (PS1, PS1.stat().st_size))
    return 0


if __name__ == "__main__":
    sys.exit(main())
