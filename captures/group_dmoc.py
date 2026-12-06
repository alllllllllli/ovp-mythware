"""Group all DMOC / OONC / CANC packets by (flags, cmd, sub) and print unique templates."""
import struct, sys, os, binascii
from parse_signin import read_pcapng, parse_eth_ip_udp


def u32(p, o):
    if o + 4 > len(p):
        return None
    return struct.unpack_from("<I", p, o)[0]


for path in sys.argv[1:]:
    print("#" * 100)
    print("FILE:", os.path.basename(path))
    groups = {}
    for ts, iface, raw in read_pcapng(path):
        r = parse_eth_ip_udp(raw)
        if not r:
            continue
        src, dst, sp, dp, payload = r
        if 4705 not in (sp, dp) or len(payload) < 4:
            continue
        t = payload[:4].decode("ascii", "replace")
        if t == "DMOC":
            flags, cmd, sub = u32(payload, 0x2C), u32(payload, 0x34), u32(payload, 0x38)
            key = (t, flags, cmd, sub, len(payload))
        elif t in ("CANC", "OONC"):
            cmd, sub = u32(payload, 0x2C), u32(payload, 0x30)
            key = (t, None, cmd, sub, len(payload))
        else:
            continue
        groups.setdefault(key, []).append((src, sp, dst, dp, payload))

    for key in sorted(groups, key=lambda k: (k[0], str(k[2]), str(k[3]), k[4])):
        rows = groups[key]
        src, sp, dst, dp, payload = rows[0]
        t, flags, cmd, sub, ln = key
        print(f"\n{t} flags={flags if flags is None else hex(flags)} cmd={cmd if cmd is None else hex(cmd)}"
              f" sub={sub if sub is None else hex(sub)} len={ln}  count={len(rows)}"
              f"  {src}:{sp}->{dst}:{dp}")
        print("   ", binascii.hexlify(payload[:0x60]).decode())
        if len(payload) > 0x60:
            print("    ...", binascii.hexlify(payload[0x60:0x90]).decode(), f"(total {len(payload)})")
