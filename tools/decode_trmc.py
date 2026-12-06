#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Pull the student's TRMC acknowledgements out of a capture and check whether the
GUID they carry matches the GUID of the DMOC packet we injected."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parse_pcapng_dmoc import parse, ts_seconds, udp_ipv4  # noqa: E402


def main(path):
    idbs, eps = parse(path)
    ours = []
    receipts = []
    for ep in eps:
        u = udp_ipv4(ep["data"])
        if not u:
            continue
        p = u["payload"]
        ts, _ = ts_seconds(idbs, ep)
        if u["src"] == "192.168.100.157" and p.startswith(b"DMOC"):
            ours.append((ts, u, p))
        if u["src"] == "192.168.100.165" and p.startswith(b"TRMC"):
            receipts.append((ts, u, p))

    print("our DMOC frames:", len(ours))
    for ts, u, p in ours:
        print("  %.6f  guid=%s  len=%d" % (ts, p[12:28].hex(), len(p)))
    print("student TRMC frames:", len(receipts))
    seen = set()
    for ts, u, p in receipts:
        if p in seen:
            continue
        seen.add(p)
        print("  %.6f  len=%d  hex=%s" % (ts, len(p), p.hex()))
        g = p[12:28].hex() if len(p) >= 28 else ""
        print("           guid_field=%s" % g)
        if ours:
            match = any(p[12:28] == o[2][12:28] for o in ours)
            print("           guid matches our DMOC: %s" % match)
            dt = ts - min(o[0] for o in ours)
            print("           delay after our DMOC: %.3f ms" % (dt * 1000))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
