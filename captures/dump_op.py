import struct, sys, os
sys.path.insert(0, r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures")
from pcapng_tool import parse_pcapng, eth_parse, parse_ipv4, parse_udp

def pkts(path):
    ifaces, pkts_ = parse_pcapng(path)
    out = []
    for t, iface, raw in pkts_:
        lt = ifaces[iface] if iface < len(ifaces) else 1
        et, l3, _ = eth_parse(raw, lt)
        if et != 0x0800:
            continue
        ip = parse_ipv4(l3)
        if not ip or ip['proto'] != 17:
            continue
        u = parse_udp(ip['l4'])
        if not u or 4705 not in (u['sport'], u['dport']):
            continue
        out.append((t, ip['src'], ip['dst'], u['sport'], u['dport'], u['payload']))
    return out

if __name__ == '__main__':
    path = sys.argv[1]
    want = sys.argv[2] if len(sys.argv) > 2 else None
    limit = int(sys.argv[3]) if len(sys.argv) > 3 else 6
    ps = pkts(path)
    shown = {}
    for t, s, d, sp, dp, pl in ps:
        op = pl[:4]
        if want and op.decode('latin1') != want:
            continue
        n = shown.get(op, 0)
        if n >= limit:
            continue
        shown[op] = n + 1
        print(f"=== op={op.decode('latin1')} {s}:{sp} -> {d}:{dp} len={len(pl)} t={t}")
        for i in range(0, len(pl), 16):
            chunk = pl[i:i+16]
            hx = ' '.join(f'{b:02x}' for b in chunk)
            asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            print(f"  {i:04x}  {hx:<48}  {asc}")
        print()
