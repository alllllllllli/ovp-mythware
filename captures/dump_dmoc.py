"""Dump DMOC/TRMC transactions with exact offsets + UTF-16 string extraction."""
import struct, sys, os, binascii
from parse_signin import read_pcapng, parse_eth_ip_udp

SKIP = {"LANT", "OONC", "CANC", "DENT", "SRNT"}


def u32(p, o):
    return struct.unpack_from("<I", p, o)[0]


def utf16_strings(p, start=0, minlen=3):
    out = []
    i = start
    while i + 2 <= len(p):
        best = None
        j = i
        chars = []
        while j + 2 <= len(p):
            c = struct.unpack_from("<H", p, j)[0]
            if 0x20 <= c <= 0x7E or c in (0x3000,) or 0x4E00 <= c <= 0x9FFF or 0xFF00 <= c <= 0xFFEF:
                chars.append(chr(c))
                j += 2
            elif c == 0:
                break
            else:
                break
        if len(chars) >= minlen:
            out.append((i, "".join(chars)))
            i = j + 2
        else:
            i += 1
    return out


def dump_offsets(p):
    lines = []
    for o in range(0, len(p), 16):
        chunk = p[o:o + 16]
        h = " ".join(f"{b:02x}" for b in chunk)
        a = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"  {o:04x}  {h:<47}  {a}")
    return "\n".join(lines)


for path in sys.argv[1:]:
    print("#" * 110)
    print("FILE:", os.path.basename(path))
    pkts = read_pcapng(path)
    seen = set()
    rows = []
    for ts, iface, raw in pkts:
        r = parse_eth_ip_udp(raw)
        if not r:
            continue
        src, dst, sp, dp, payload = r
        if 4705 not in (sp, dp) or len(payload) < 4:
            continue
        t = payload[:4].decode("ascii", "replace")
        if t in SKIP:
            continue
        rows.append((ts, src, sp, dst, dp, payload, t))

    # dedupe identical payloads
    uniq = []
    for ts, src, sp, dst, dp, payload, t in rows:
        k = (src, sp, dst, dp, payload)
        if k in seen:
            continue
        seen.add(k)
        uniq.append((ts, src, sp, dst, dp, payload, t))

    print(f"total filtered={len(rows)} unique={len(uniq)}")
    for ts, src, sp, dst, dp, payload, t in uniq:
        print("\n" + "=" * 100)
        print(f"{t}  {src}:{sp} -> {dst}:{dp}   total_len={len(payload)}")
        if len(payload) >= 0x0C:
            print(f"  magic={payload[0:4]!r} version=0x{u32(payload,4):08x} lenfield={u32(payload,8)}"
                  f" (total-28={len(payload)-28})")
        if len(payload) >= 0x1C:
            print(f"  +0x0C GUID = {binascii.hexlify(payload[0x0C:0x1C]).decode()}")
        if len(payload) >= 0x2C:
            print(f"  +0x1C={u32(payload,0x1C)}  +0x20={'.'.join(str(b) for b in payload[0x20:0x24])}"
                  f"  +0x24={u32(payload,0x24)}  +0x28={u32(payload,0x28)}")
            print(f"  +0x2C=0x{u32(payload,0x2C):x}  +0x30=0x{u32(payload,0x30):x}")
        if len(payload) >= 0x38:
            print(f"  +0x34=0x{u32(payload,0x34):x} ({u32(payload,0x34)})  +0x38=0x{u32(payload,0x38):x} ({u32(payload,0x38)})")
        print("  -- hex --")
        print(dump_offsets(payload))
        ss = utf16_strings(payload, 0x30)
        if ss:
            print("  -- utf16 strings (offset, text) --")
            for o, s in ss:
                print(f"     +0x{o:03x}  {s!r}")
        print("  -- dwords from 0x2C --")
        vals = []
        for o in range(0x2C, min(len(payload), 0x60), 4):
            vals.append(f"+0x{o:02x}=0x{u32(payload,o):08x}")
        print("     " + "  ".join(vals))
