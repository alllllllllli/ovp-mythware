"""Precise field analysis of the sign-in DMOC packets."""
import struct, sys, os, binascii
from parse_signin import read_pcapng, parse_eth_ip_udp

SKIP = {"LANT", "OONC", "CANC", "DENT", "SRNT", "DMOC_skip"}


def u32(p, o):
    return struct.unpack_from("<I", p, o)[0]


def tail_line(p, start):
    out = []
    for o in range(start, len(p)):
        out.append(f"{o:03x}:{p[o]:02x}")
    return " ".join(out)


for path in sys.argv[1:]:
    print("#" * 100)
    print("FILE:", os.path.basename(path))
    pkts = read_pcapng(path)
    seen = set()
    for ts, iface, raw in pkts:
        r = parse_eth_ip_udp(raw)
        if not r:
            continue
        src, dst, sp, dp, payload = r
        if 4705 not in (sp, dp) or len(payload) < 4:
            continue
        t = payload[:4].decode("ascii", "replace")
        if t in ("LANT", "OONC", "CANC", "DENT", "SRNT"):
            continue
        k = (src, sp, dst, dp, payload)
        if k in seen:
            continue
        seen.add(k)
        n = len(payload)
        print("\n" + "=" * 96)
        print(f"{t} {src}:{sp} -> {dst}:{dp}  len={n} (0x{n:x})")
        if n >= 0x2C:
            print(f"  +0x1C={u32(payload,0x1C)}  +0x20={'.'.join(map(str,payload[0x20:0x24]))}"
                  f"  +0x24={u32(payload,0x24)}  +0x28={u32(payload,0x28)}"
                  f"   (len-41={n-41})")
            print(f"  +0x2C=0x{u32(payload,0x2C):x}  +0x30=0x{u32(payload,0x30):x}"
                  f"  +0x34=0x{u32(payload,0x34):x}  +0x38=0x{u32(payload,0x38):x}")
        # find non-zero regions after 0x2C
        print("  non-zero runs from 0x2C:")
        runs = []
        i = 0x2C
        while i < n:
            if payload[i] != 0:
                j = i
                while j < n and payload[j] != 0:
                    j += 1
                runs.append((i, j, payload[i:j]))
                i = j
            else:
                i += 1
        for a, b, data in runs:
            asc = "".join(chr(c) if 32 <= c < 127 else "." for c in data)
            print(f"    [0x{a:03x}..0x{b-1:03x}] {len(data):3d}B  {binascii.hexlify(data).decode()}  {asc!r}")
        print("  last 24 bytes:", tail_line(payload, max(0, n - 24)))
