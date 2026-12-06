"""Test checksum hypotheses for the trailing bytes of DMOC packets."""
import sys, struct
from parse_signin import read_pcapng, parse_eth_ip_udp

TARGETS = {}

for path in sys.argv[1:]:
    for ts, iface, raw in read_pcapng(path):
        r = parse_eth_ip_udp(raw)
        if not r:
            continue
        src, dst, sp, dp, p = r
        if 4705 not in (sp, dp) or len(p) < 20 or p[:4] != b"DMOC":
            continue
        TARGETS[(len(p), struct.unpack_from("<I", p, 0x38)[0] if len(p) > 0x38 else None, src)] = p

print(f"{'len':>5} {'sub':>4} {'src':>16}  tail2   sum8  sum16  xor8  tail_as_u16")
for (n, sub, src), p in sorted(TARGETS.items()):
    head = p[:-2]
    tail = p[-2:]
    s8 = sum(head) & 0xFF
    s16 = sum(head) & 0xFFFF
    x8 = 0
    for b in head:
        x8 ^= b
    print(f"{n:5d} {str(sub):>4} {src:>16}  {tail.hex():>5}   {s8:#04x}  {s16:#06x}  {x8:#04x}  {struct.unpack('<H', tail)[0]:#06x}")

# Also: maybe tail is checksum of whole packet including itself = 0?
print("\n-- whole-packet sum == 0 ? --")
for (n, sub, src), p in sorted(TARGETS.items()):
    print(f"  len={n} sub={sub} sum8={sum(p)&0xFF:#04x} sum16={sum(p)&0xFFFF:#06x} xor8={__import__('functools').reduce(lambda a,b:a^b,p,0):#04x}")

# Dump exact last 8 bytes with preceding context
print("\n-- tail context --")
for (n, sub, src), p in sorted(TARGETS.items()):
    print(f"  len={n} sub={sub}: ...{p[-12:].hex()}")
