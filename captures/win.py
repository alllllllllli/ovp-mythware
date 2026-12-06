import struct, sys, os, datetime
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

def ts2dt(t):
    # pcapng timestamp microseconds
    return datetime.datetime.fromtimestamp(t / 1e6)

path = sys.argv[1]
lo = float(sys.argv[2]) if len(sys.argv) > 2 else 0
hi = float(sys.argv[3]) if len(sys.argv) > 3 else 9e18
ps = pkts(path)
print(f"{os.path.basename(path)}: total udp4705={len(ps)}")
sel = [p for p in ps if lo <= p[0] <= hi]
print(f"window packets={len(sel)}")
if sel:
    print(f"  t range: {ts2dt(sel[0][0])} .. {ts2dt(sel[-1][0])}")
from collections import Counter
c = Counter((p[1], p[2], p[3], p[4], p[5][:4].decode('latin1'), len(p[5])) for p in sel)
for k, v in c.most_common(30):
    print(f"  {k[0]}:{k[2]} -> {k[1]}:{k[3]}  op={k[4]} len={k[5]}  x{v}")
