"""Offline replay check: rebuild every real DMOC packet from parsed fields and compare."""
import sys, struct, os
sys.path.insert(0, r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\src")
from mythware_signin import (build_name_packet, parse_packet, SUB_PROBE, SUB_SIGNIN,
                             SUB_SESSION, SUB_REPLY, CMD_NAME)
from parse_signin import read_pcapng, parse_eth_ip_udp

cap = sys.argv[1]
seen = set()
ok = fail = 0
for ts, iface, raw in read_pcapng(cap):
    r = parse_eth_ip_udp(raw)
    if not r:
        continue
    src, dst, sp, dp, p = r
    if 4705 not in (sp, dp) or p[:4] != b"DMOC":
        continue
    if (src, p) in seen:
        continue
    seen.add((src, p))
    info = parse_packet(p)
    if not info or info["cmd"] != CMD_NAME:
        continue
    sub = info["sub"]
    body = info["body"]
    if sub == SUB_PROBE:
        # body = u32(0) + IP(4) + u32(1) + SID[128] + tail(2)
        sid = body[12:12 + 128].decode("utf-16-le").split("\x00")[0]
        built, _ = build_name_packet(p[0x20:0x24], SUB_PROBE, sid, guid=info["guid"])
        label = f"probe sid={sid!r}"
    elif sub == SUB_SIGNIN:
        sid = body[4:4 + 128].decode("utf-16-le").split("\x00")[0]
        name = body[132:132 + 256].decode("utf-16-le").split("\x00")[0]
        built, _ = build_name_packet(p[0x20:0x24], SUB_SIGNIN, sid, name, guid=info["guid"])
        label = f"signin sid={sid!r} name={name!r}"
    else:
        print(f"  SKIP sub={sub} len={len(p)} (教师->学生，不构造)")
        continue
    if built == p:
        ok += 1
        print(f"  OK   {label}  {len(p)}B")
    else:
        fail += 1
        print(f"  FAIL {label}  built={len(built)}B real={len(p)}B")
        for i, (a, b) in enumerate(zip(built, p)):
            if a != b:
                print(f"       first diff @0x{i:03x}: built={a:02x} real={b:02x}")
                break
print(f"\nresult: ok={ok} fail={fail}")
sys.exit(0 if fail == 0 else 1)
