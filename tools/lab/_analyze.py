"""Ad-hoc pcapng analyzer for the Mythware lab baseline captures.
Read-only analysis aid; not part of the delivered harness."""
import sys, struct, collections, json

def blocks(buf):
    off = 0
    n = len(buf)
    while off + 12 <= n:
        btype, blen = struct.unpack_from('<II', buf, off)
        if blen < 12 or off + blen > n:
            break
        body = buf[off + 8: off + blen - 4]
        yield btype, body, off
        off += blen

def parse(path):
    buf = open(path, 'rb').read()
    idbs = []
    packets = []   # (ts_raw, iface, data)
    for btype, body, off in blocks(buf):
        if btype == 0x00000001:      # IDB
            linktype = struct.unpack_from('<H', body, 0)[0]
            tsresol = 6
            # options
            p = 8
            while p + 4 <= len(body):
                code, ln = struct.unpack_from('<HH', body, p)
                if code == 0:
                    break
                val = body[p + 4: p + 4 + ln]
                if code == 9 and ln >= 1:
                    tsresol = val[0] & 0x7f
                p += 4 + ln + ((4 - ln % 4) % 4)
            idbs.append((linktype, tsresol))
        elif btype == 0x00000006:    # EPB
            iface, tsh, tsl, caplen, origlen = struct.unpack_from('<IIIII', body, 0)
            ts = (tsh << 32) | tsl
            packets.append((ts, iface, body[20:20 + caplen]))
        elif btype == 0x00000003:    # SPB
            packets.append((0, 0, body[4:]))
    return idbs, packets

def ip4(pkt):
    """Return (src, dst, proto, payload_off, total_len) or None."""
    if len(pkt) < 14:
        return None
    et = struct.unpack_from('>H', pkt, 12)[0]
    off = 14
    while et in (0x8100, 0x88a8):
        if len(pkt) < off + 4:
            return None
        et = struct.unpack_from('>H', pkt, off + 2)[0]
        off += 4
    if et != 0x0800 or len(pkt) < off + 20:
        return None
    ihl = (pkt[off] & 0x0f) * 4
    proto = pkt[off + 9]
    tot = struct.unpack_from('>H', pkt, off + 2)[0]
    src = '.'.join(str(b) for b in pkt[off + 12:off + 16])
    dst = '.'.join(str(b) for b in pkt[off + 16:off + 20])
    return src, dst, proto, off + ihl, tot

def main(path):
    idbs, packets = parse(path)
    print('file', path, 'idbs', idbs, 'pkts', len(packets))
    if not packets:
        return
    ts = [p[0] for p in packets if p[0]]
    if ts:
        print('ts first/last raw', ts[0], ts[-1], 'span_raw', ts[-1] - ts[0])
    seen = collections.Counter()
    lens = collections.Counter()
    tmin = None
    samples = {}
    for tsr, iface, data in packets:
        r = ip4(data)
        if not r:
            seen[('non-ipv4', iface)] += 1
            continue
        src, dst, proto, poff, tot = r
        if proto != 17:
            seen[('proto%d' % proto, src, dst)] += 1
            continue
        if len(data) < poff + 8:
            continue
        sport, dport, ulen = struct.unpack_from('>HHH', data, poff)
        payload = data[poff + 8: poff + ulen]
        key = (src, sport, dst, dport)
        seen[key] += 1
        lens[len(payload)] += 1
        if key not in samples:
            samples[key] = (tsr, payload[:96].hex())
    print('\n--- flows ---')
    for k, v in seen.most_common(40):
        print(v, k)
    print('\n--- udp payload lengths ---')
    for k, v in lens.most_common(20):
        print(v, 'len', k)
    print('\n--- first sample per flow ---')
    for k, (tsr, hx) in samples.items():
        print(k, 'ts', tsr, '\n   ', hx)

if __name__ == '__main__':
    main(sys.argv[1])
