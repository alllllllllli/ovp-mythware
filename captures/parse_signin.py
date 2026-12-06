"""Parse pcapng, extract UDP payloads, print DMOC-family header + hexdump."""
import struct, sys, os, binascii


def read_pcapng(path):
    d = open(path, "rb").read()
    off = 0
    pkts = []
    while off < len(d):
        if off + 8 > len(d):
            break
        btype, blen = struct.unpack_from("<II", d, off)
        if blen < 12 or off + blen > len(d):
            break
        body = d[off + 8: off + blen - 4]
        if btype == 6:  # Enhanced Packet Block
            iface, ts_hi, ts_lo, cap, orig = struct.unpack_from("<IIIII", body, 0)
            ts = (ts_hi << 32) | ts_lo
            pkts.append((ts, iface, body[20:20 + cap]))
        off += blen
    return pkts


def parse_eth_ip_udp(raw):
    """Return (src_ip, dst_ip, src_port, dst_port, payload) or None."""
    if len(raw) < 14:
        return None
    # skip Ethernet (handle 4-byte VLAN tag once or twice)
    etype = struct.unpack_from(">H", raw, 12)[0]
    o = 14
    while etype in (0x8100, 0x88A8):
        if len(raw) < o + 4:
            return None
        etype = struct.unpack_from(">H", raw, o + 2)[0]
        o += 4
    if etype != 0x0800:
        return None
    ip = o
    if len(raw) < ip + 20:
        return None
    ihl = (raw[ip] & 0x0F) * 4
    proto = raw[ip + 9]
    if proto != 17:
        return None
    tot = struct.unpack_from(">H", raw, ip + 2)[0]
    src = ".".join(str(b) for b in raw[ip + 12: ip + 16])
    dst = ".".join(str(b) for b in raw[ip + 16: ip + 20])
    udp = ip + ihl
    if len(raw) < udp + 8:
        return None
    sp, dp, ulen = struct.unpack_from(">HHH", raw, udp)
    payload = raw[udp + 8: ip + tot]
    return src, dst, sp, dp, payload


def tag_of(p):
    if len(p) >= 4:
        t = p[:4]
        try:
            return t.decode("ascii")
        except Exception:
            return t.hex()
    return ""


def dump(p, maxlen=400):
    h = binascii.hexlify(p[:maxlen]).decode()
    return " ".join(h[i:i + 2] for i in range(0, len(h), 2))


def main():
    for path in sys.argv[1:]:
        print("=" * 100)
        print("FILE:", os.path.basename(path))
        pkts = read_pcapng(path)
        print("raw packets:", len(pkts))
        flows = {}
        sig = []
        for ts, iface, raw in pkts:
            r = parse_eth_ip_udp(raw)
            if not r:
                continue
            src, dst, sp, dp, payload = r
            if 4705 not in (sp, dp):
                continue
            key = (src, sp, dst, dp)
            flows[key] = flows.get(key, 0) + 1
            sig.append((ts, src, sp, dst, dp, payload))
        print("UDP/4705 packets:", len(sig))
        print("\n-- flow summary --")
        for k, v in sorted(flows.items(), key=lambda x: -x[1]):
            print(f"  {k[0]}:{k[1]} -> {k[2]}:{k[3]}   x{v}")
        print("\n-- packets (non-LANT) --")
        for ts, src, sp, dst, dp, payload in sig:
            tg = tag_of(payload)
            if tg == "LANT":
                continue
            plen = struct.unpack_from("<I", payload, 8)[0] if len(payload) >= 12 else -1
            print(f"\n[{ts}] {src}:{sp} -> {dst}:{dp}  len={len(payload)} tag={tg} hdrlen={plen}")
            print("   ", dump(payload))
        print("\n-- LANT count:", sum(1 for s in sig if tag_of(s[5]) == "LANT"))


if __name__ == "__main__":
    main()
