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
    return datetime.datetime.fromtimestamp(t / 1e6).strftime('%H:%M:%S.%f')[:-3]

path = sys.argv[1]
ops = sys.argv[2].split(',')
ps = pkts(path)
shown = {o: 0 for o in ops}
limits = {o: 4 for o in ops}
for t, s, d, sp, dp, pl in ps:
    op = pl[:4].decode('latin1')
    if op not in ops:
        continue
    if shown[op] >= limits[op]:
        continue
    shown[op] += 1
    print(f"=== [{ts2dt(t)}] op={op} {s}:{sp} -> {d}:{dp} len={len(pl)}")
    for i in range(0, min(len(pl), 160), 16):
        chunk = pl[i:i+16]
        hx = ' '.join(f'{b:02x}' for b in chunk)
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print(f"  {i:04x}  {hx:<48}  {asc}")
    print()
print("counts:", {o: sum(1 for p in ps if p[5][:4].decode('latin1') == o) for o in ops})
