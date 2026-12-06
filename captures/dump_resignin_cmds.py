import sys, os, glob, struct, datetime
sys.path.insert(0, r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures")
from pcapng_tool import parse_pcapng, eth_parse, parse_ipv4, parse_udp

def pk(path):
    ifaces, pkts_ = parse_pcapng(path)
    out = []
    for t, iface, raw in pkts_:
        lt = ifaces[iface] if iface < len(ifaces) else 1
        et, l3, _ = eth_parse(raw, lt)
        if et != 0x0800: continue
        ip = parse_ipv4(l3)
        if not ip or ip['proto'] != 17: continue
        u = parse_udp(ip['l4'])
        if not u or 4705 not in (u['sport'], u['dport']): continue
        out.append((t, ip['src'], ip['dst'], u['sport'], u['dport'], u['payload']))
    return out

def fmt(t): return datetime.datetime.fromtimestamp(t/1e6).strftime('%H:%M:%S.%f')[:-3]

path = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\teacher_re_signin.pcapng"
ps = pk(path)
seen = set()
for t, s, d, sp, dp, pl in ps:
    if len(pl) < 0x3c or pl[:4] != b'DMOC': continue
    cmd = struct.unpack_from('<I', pl, 0x34)[0]
    sub = struct.unpack_from('<I', pl, 0x38)[0]
    if cmd != 0x1b: continue
    key = (sub, s, d, len(pl))
    if key in seen: continue
    seen.add(key)
    print("=" * 78)
    print(f"[{fmt(t)}] sub=0x{sub:02x}  {s} -> {d}  len={len(pl)}")
    for i in range(0, len(pl), 16):
        chunk = pl[i:i+16]
        hx = ' '.join(f'{b:02x}' for b in chunk)
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print(f"  {i:04x}  {hx:<48}  {asc}")
