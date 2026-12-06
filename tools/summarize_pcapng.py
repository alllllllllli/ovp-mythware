#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Summarise every frame in a pcapng: who talked to whom, on which ports, with
which first four payload bytes. Used to prove no third party (e.g. the teacher
host) pushed the same command, and to see whether the student replied at all."""
import struct
import sys
from collections import OrderedDict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parse_pcapng_dmoc import parse, ts_seconds, udp_ipv4  # noqa: E402


def main(path):
    idbs, eps = parse(path)
    print("file:", Path(path).name, " packets:", len(eps))
    agg = OrderedDict()
    for ep in eps:
        u = udp_ipv4(ep["data"])
        if not u:
            continue
        p = u["payload"]
        key = (u["src"], u["sport"], u["dst"], u["dport"], p[:4].hex(), len(p))
        ts, _ = ts_seconds(idbs, ep)
        e = agg.setdefault(key, {"n": 0, "first": ts, "last": ts})
        e["n"] += 1
        e["first"] = min(e["first"], ts)
        e["last"] = max(e["last"], ts)
    import datetime
    tz = datetime.timezone(datetime.timedelta(hours=8))
    print("%-16s %-6s %-16s %-6s %-8s %-5s %5s  %s .. %s" % (
        "src", "sport", "dst", "dport", "first4", "len", "cnt", "first", "last"))
    for (src, sp, dst, dp, f4, ln), e in agg.items():
        print("%-16s %-6d %-16s %-6d %-8s %-5d %5d  %s .. %s" % (
            src, sp, dst, dp, f4, ln, e["n"],
            datetime.datetime.fromtimestamp(e["first"], tz).strftime("%H:%M:%S.%f"),
            datetime.datetime.fromtimestamp(e["last"], tz).strftime("%H:%M:%S.%f")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
