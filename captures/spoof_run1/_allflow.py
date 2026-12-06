import sys, os
sys.path.insert(0, os.path.abspath("captures"))
from parse_signin import read_pcapng, parse_eth_ip_udp
from collections import Counter
c = Counter(); tot = 0
for ts, iface, raw in read_pcapng(sys.argv[1]):
    p = parse_eth_ip_udp(raw)
    if not p:
        tot += 1; continue
    src, dst, sp, dp, payload = p
    c[(src, dst, sp, dp)] += 1
print("非UDP报文:", tot)
for (src, dst, sp, dp), n in c.most_common(25):
    print(f"  {src}:{sp} -> {dst}:{dp}  x{n}")
print("总流:", len(c), "总包:", sum(c.values()) + tot)
