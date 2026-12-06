"""Timeline: all 4705 packets in a window around a given timestamp, tagged & condensed."""
import struct, sys
from parse_signin import read_pcapng, parse_eth_ip_udp


def u32(p, o):
    if o + 4 > len(p):
        return None
    return struct.unpack_from("<I", p, o)[0]


path = sys.argv[1]
lo = int(sys.argv[2]) if len(sys.argv) > 2 else 0
hi = int(sys.argv[3]) if len(sys.argv) > 3 else 1 << 62

rows = []
for ts, iface, raw in read_pcapng(path):
    r = parse_eth_ip_udp(raw)
    if not r:
        continue
    src, dst, sp, dp, payload = r
    if 4705 not in (sp, dp) or len(payload) < 4:
        continue
    if not (lo <= ts <= hi):
        continue
    t = payload[:4].decode("ascii", "replace")
    extra = ""
    def hx(o):
        v = u32(payload, o)
        return "na" if v is None else f"0x{v:x}"

    if t == "DMOC":
        extra = f"flags={hx(0x2C)} cmd={hx(0x34)} sub={hx(0x38)}"
    elif t in ("CANC", "OONC"):
        extra = f"c28={hx(0x28)} c2c={hx(0x2C)} c30={hx(0x30)}"
    elif t in ("DENT", "SRNT"):
        extra = f"c1c={hx(0x1C)}"
    rows.append((ts, src, sp, dst, dp, t, len(payload), extra))

# collapse consecutive identical (tag,dir,extra)
print(f"window {lo}..{hi}  packets={len(rows)}")
prev = None
count = 0
for ts, src, sp, dst, dp, t, ln, extra in rows:
    key = (t, src, sp, dst, dp, ln, extra)
    if key == prev:
        count += 1
        continue
    if prev is not None and count:
        print(f"      ... x{count+1}")
    print(f"[{ts}] {t:5} {src}:{sp} -> {dst}:{dp} len={ln} {extra}")
    prev = key
    count = 0
if prev is not None and count:
    print(f"      ... x{count+1}")
