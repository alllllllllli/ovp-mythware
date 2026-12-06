import struct, sys, os, datetime
sys.path.insert(0, r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures")
from pcapng_tool import parse_pcapng, eth_parse, parse_ipv4, parse_udp

ROUTINE = {'CANC', 'OONC', 'SRNT', 'LANT', 'DENT'}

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

def fmt(t):
    return datetime.datetime.fromtimestamp(t / 1e6).strftime('%H:%M:%S.%f')[:-3]

for path in sys.argv[1:]:
    print("=" * 80)
    print(os.path.basename(path))
    ps = pkts(path)
    seen = {}
    for t, s, d, sp, dp, pl in ps:
        op = pl[:4].decode('latin1')
        if op in ROUTINE:
            continue
        # group by (op, src, dst, len, sig) to dedupe identical bursts
        sig = pl[8:32].hex()
        key = (op, s, d, len(pl), sig)
        if key in seen:
            seen[key][1] += 1
            continue
        seen[key] = [t, 1, pl]
    for key, (t, cnt, pl) in sorted(seen.items(), key=lambda x: x[1][0]):
        op, s, d, ln, _ = key
        print(f"[{fmt(t)}] x{cnt} {op} {s}->{d} len={ln}")
        print(f"    {pl[:64].hex(' ')}")
