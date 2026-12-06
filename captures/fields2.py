"""Exact field table for every unique DMOC packet across captures."""
import struct, sys, os, binascii
from parse_signin import read_pcapng, parse_eth_ip_udp

SKIP = {"LANT", "OONC", "CANC", "DENT", "SRNT"}


def u32(p, o):
    if o + 4 > len(p):
        return None
    return struct.unpack_from("<I", p, o)[0]


for path in sys.argv[1:]:
    print("#" * 100)
    print("FILE:", os.path.basename(path))
    seen = set()
    rows = []
    for ts, iface, raw in read_pcapng(path):
        r = parse_eth_ip_udp(raw)
        if not r:
            continue
        src, dst, sp, dp, payload = r
        if 4705 not in (sp, dp) or len(payload) < 4:
            continue
        t = payload[:4].decode("ascii", "replace")
        if t in SKIP:
            continue
        k = (src, sp, dst, dp, payload)
        if k in seen:
            continue
        seen.add(k)
        rows.append((ts, src, sp, dst, dp, payload, t))

    for ts, src, sp, dst, dp, payload, t in rows:
        n = len(payload)
        print("\n" + "-" * 92)
        print(f"{t}  {src}:{sp} -> {dst}:{dp}   len={n}")
        if t != "DMOC":
            print("   hdr:", binascii.hexlify(payload[:20]).decode())
            continue
        f = {o: u32(payload, o) for o in range(0x1C, min(n, 0x40), 4)}
        print("   " + "  ".join(f"+{o:#04x}={v if v is None else hex(v)}" for o, v in f.items()))
        print(f"   checks: total-28={n-28} (f+08={u32(payload,8)})  total-41={n-41} (f+24={u32(payload,0x24)},f+28={u32(payload,0x28)})")
        # guess body start
        for start in (0x38, 0x3C):
            if n > start:
                print(f"   body@{start:#04x} ({n-start}B): {binascii.hexlify(payload[start:start+40]).decode()} ...")
