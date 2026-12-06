"""Summarize tags + show only packets whose tag is NOT in the baseline noise set."""
import struct, sys, os, binascii
from parse_signin import read_pcapng, parse_eth_ip_udp, tag_of, dump

NOISE = {"LANT", "OONC", "CANC", "DENT", "SRNT", "ANNO", "MESS", "LOGO"}

for path in sys.argv[1:]:
    pkts = read_pcapng(path)
    print("=" * 100)
    print("FILE:", os.path.basename(path), "raw:", len(pkts))
    hist = {}
    keep = []
    for ts, iface, raw in pkts:
        r = parse_eth_ip_udp(raw)
        if not r:
            continue
        src, dst, sp, dp, payload = r
        if 4705 not in (sp, dp):
            continue
        t = tag_of(payload)
        hist[t] = hist.get(t, 0) + 1
        if t not in NOISE:
            keep.append((ts, src, sp, dst, dp, payload, t))
    print("-- tag histogram --")
    for k, v in sorted(hist.items(), key=lambda x: -x[1]):
        print(f"   {k!r:12} x{v}")
    print(f"\n-- non-noise packets: {len(keep)} --")
    for ts, src, sp, dst, dp, payload, t in keep:
        hl = struct.unpack_from("<I", payload, 8)[0] if len(payload) >= 12 else -1
        print(f"\n[{ts}] {src}:{sp} -> {dst}:{dp} len={len(payload)} tag={t} hdrlen={hl}")
        print("   ", dump(payload, 700))
