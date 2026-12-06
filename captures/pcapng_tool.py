import struct, sys, os, json

def parse_pcapng(path):
    data = open(path, 'rb').read()
    off = 0
    interfaces = []
    packets = []
    linktype = None
    while off + 12 <= len(data):
        btype = struct.unpack_from('<I', data, off)[0]
        if btype == 0x0A0D0D0A:  # SHB
            blen = struct.unpack_from('<I', data, off + 4)[0]
            off += blen
            continue
        blen = struct.unpack_from('<I', data, off + 4)[0]
        if blen < 12 or off + blen > len(data):
            break
        body = data[off + 8: off + blen - 4]
        if btype == 0x00000001:  # IDB
            lt = struct.unpack_from('<H', body, 0)[0]
            interfaces.append(lt)
            if linktype is None:
                linktype = lt
        elif btype == 0x00000006:  # EPB
            iface, tsh, tsl, cap, orig = struct.unpack_from('<IIIII', body, 0)
            pkt = body[20:20 + cap]
            t = (tsh << 32) | tsl
            packets.append((t, iface, pkt))
        elif btype == 0x00000003:  # SPB
            cap = struct.unpack_from('<I', body, 0)[0]
            pkt = body[4:4 + cap]
            packets.append((0, 0, pkt))
        elif btype == 0x00000004:  # NRB
            pass
        off += blen
    return interfaces, packets


def eth_parse(pkt, linktype):
    """Return (ethertype, payload, l3off)."""
    if linktype == 1:  # Ethernet
        if len(pkt) < 14:
            return None, None, 0
        et = struct.unpack_from('>H', pkt, 12)[0]
        l3 = 14
        # handle VLAN
        while et == 0x8100 and len(pkt) >= l3 + 4:
            et = struct.unpack_from('>H', pkt, l3 + 2)[0]
            l3 += 4
        return et, pkt[l3:], l3
    elif linktype == 113:  # Linux SLL
        et = struct.unpack_from('>H', pkt, 14)[0]
        return et, pkt[16:], 16
    elif linktype == 0:  # NULL/loopback
        et = 0x0800
        return et, pkt[4:], 4
    return None, None, 0


def parse_ipv4(payload):
    if len(payload) < 20:
        return None
    vihl = payload[0]
    ihl = (vihl & 0x0F) * 4
    proto = payload[9]
    src = '.'.join(str(b) for b in payload[12:16])
    dst = '.'.join(str(b) for b in payload[16:20])
    total = struct.unpack_from('>H', payload, 2)[0]
    return {'ihl': ihl, 'proto': proto, 'src': src, 'dst': dst, 'total': total, 'l4': payload[ihl:]}


def parse_udp(l4):
    if len(l4) < 8:
        return None
    sp, dp, ln, cs = struct.unpack_from('>HHHH', l4, 0)
    return {'sport': sp, 'dport': dp, 'len': ln, 'payload': l4[8:]}


def analyze(path, verbose=True):
    ifaces, pkts = parse_pcapng(path)
    print(f"== {os.path.basename(path)} : interfaces={ifaces} packets={len(pkts)}")
    udp = []
    for t, iface, raw in pkts:
        lt = ifaces[iface] if iface < len(ifaces) else (ifaces[0] if ifaces else 1)
        et, l3, l3off = eth_parse(raw, lt)
        if et != 0x0800:
            continue
        ip = parse_ipv4(l3)
        if not ip or ip['proto'] != 17:
            continue
        u = parse_udp(ip['l4'])
        if not u:
            continue
        if 4705 not in (u['sport'], u['dport']):
            continue
        udp.append({'t': t, 'src': ip['src'], 'dst': ip['dst'], 'sp': u['sport'], 'dp': u['dport'],
                    'len': u['len'], 'payload': u['payload']})
    print(f"   udp4705 packets: {len(udp)}")
    if not udp:
        return udp
    # summary by (src,dst,sp,dp) and payload length
    from collections import Counter
    c = Counter((p['src'], p['dst'], p['sp'], p['dp'], len(p['payload'])) for p in udp)
    for k, v in c.most_common(40):
        print(f"   {k[0]}:{k[2]} -> {k[1]}:{k[3]}  paylen={k[4]}  x{v}")
    # distinct payload signatures
    print("   --- distinct payload prefixes ---")
    seen = {}
    for p in udp:
        key = (p['payload'][:6].hex(), len(p['payload']))
        seen.setdefault(key, []).append(p)
    for k, v in sorted(seen.items(), key=lambda x: -len(x[1])):
        print(f"   {k[0]} len={k[1]} x{len(v)}  first_ssrc={v[0]['src']}->{v[0]['dst']}")
    return udp


if __name__ == '__main__':
    for p in sys.argv[1:]:
        analyze(p)
