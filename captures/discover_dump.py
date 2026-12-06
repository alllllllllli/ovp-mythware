"""Dump one representative packet per (tag,length[,src->dst]) from a pcapng."""
import struct, sys, os, binascii, collections
from parse_signin import read_pcapng, parse_eth_ip_udp, tag_of

def u16(p,o):
    return struct.unpack_from("<H",p,o)[0] if o+2<=len(p) else None
def u32(p,o):
    return struct.unpack_from("<I",p,o)[0] if o+4<=len(p) else None

def hexdump(p):
    out=[]
    for o in range(0,len(p),16):
        c=p[o:o+16]
        out.append("  %04x  %-47s  %s"%(o," ".join("%02x"%b for b in c),"".join(chr(b) if 32<=b<127 else "." for b in c)))
    return "\n".join(out)

def utf16(p,minlen=2):
    out=[];i=0
    while i+2<=len(p):
        j=i;chars=[]
        while j+2<=len(p):
            c=struct.unpack_from("<H",p,j)[0]
            if c==0: break
            if 0x20<=c<=0x7e or 0x4e00<=c<=0x9fff or 0x3000<=c<=0x303f or 0xff00<=c<=0xffef or c in (0x0d,0x0a):
                chars.append(chr(c)); j+=2
            else: break
        if len(chars)>=minlen:
            out.append((i,"".join(chars))); i=j+2
        else: i+=1
    return out

path=sys.argv[1]
want=set(sys.argv[2:]) if len(sys.argv)>2 else None
pkts=read_pcapng(path)
rows=[]
for ts,iface,raw in pkts:
    r=parse_eth_ip_udp(raw)
    if not r: continue
    src,dst,sp,dp,pl=r
    if len(pl)<4: continue
    rows.append((ts,src,sp,dst,dp,pl,tag_of(pl)))

# 时间戳诊断
tsv=sorted(r[0] for r in rows)
print("时间戳诊断: min=%d max=%d 差=%d" % (tsv[0],tsv[-1],tsv[-1]-tsv[0]))
print("  若单位是 100ns -> %.3f s; 若 ns -> %.3f s; 若 us -> %.3f s" %
      ((tsv[-1]-tsv[0])/1e7,(tsv[-1]-tsv[0])/1e9,(tsv[-1]-tsv[0])/1e6))
print()

seen={}
for ts,src,sp,dst,dp,pl,tg in rows:
    if want and tg not in want: continue
    k=(tg,len(pl),src)
    if k in seen: continue
    seen[k]=(ts,src,sp,dst,dp,pl)

for (tg,ln,ssrc) in sorted(seen, key=lambda k:(k[0],k[1],k[2])):
    ts,src,sp,dst,dp,pl=seen[(tg,ln,ssrc)]
    all_of=sum(1 for r in rows if r[6]==tg and len(r[5])==ln)
    print("="*104)
    print("tag=%r  paylen=%d  x%d   %s:%d -> %s:%d"%(tg,ln,all_of,src,sp,dst,dp))
    print("  -- hex --")
    print(hexdump(pl))
    ss=utf16(pl)
    if ss:
        print("  -- utf16 --")
        for o,s in ss[:12]:
            print("     +0x%03x %r"%(o,s))
    print("  -- u32 序列 (前 20 个) --")
    vals=[]
    for o in range(0,min(len(pl),80),4):
        if o+4<=len(pl): vals.append("+%02x:%08x"%(o,u32(pl,o)))
    print("     "+" ".join(vals))
    print()