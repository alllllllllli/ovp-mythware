import sys, collections
from parse_signin import read_pcapng, parse_eth_ip_udp, tag_of
for path in sys.argv[1:]:
    c=collections.Counter()
    for ts,iface,raw in read_pcapng(path):
        r=parse_eth_ip_udp(raw)
        if not r: continue
        src,dst,sp,dp,pl=r
        if len(pl)<4: continue
        t=tag_of(pl)
        if t in ("ANNO","MESS","NIPQ","CANC","OONC","LANT","DENT","SRNT"):
            c[(t,len(pl),src,dst)]+=1
    print("==",path)
    for k,v in sorted(c.items(), key=lambda x:-x[1]):
        print("  %-5s len=%-5d %s -> %s  x%d"%(k[0],k[1],k[2],k[3],v))