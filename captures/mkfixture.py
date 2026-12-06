"""Extract the exact raw bytes of the real sign-in packets to fixture files."""
import sys, os, binascii
from parse_signin import read_pcapng, parse_eth_ip_udp

path = sys.argv[1]
outdir = sys.argv[2]

specs = [
    ("192.168.100.165", 450, "fixture_signin_450.hex"),
    ("192.168.100.165", 202, "fixture_probe_202.hex"),
    ("192.168.100.108", 130, "fixture_reply_130.hex"),
    ("192.168.100.108", 74, "fixture_session_74.hex"),
]
pending = {(ip, n): fn for ip, n, fn in specs}
done = {}

for ts, iface, raw in read_pcapng(path):
    r = parse_eth_ip_udp(raw)
    if not r:
        continue
    src, dst, sp, dp, p = r
    if 4705 not in (sp, dp):
        continue
    key = (src, len(p))
    if key in pending and key not in done:
        fn = os.path.join(outdir, pending[key])
        open(fn, "w", encoding="utf-8").write(binascii.hexlify(p).decode())
        done[key] = fn
        print("saved", pending[key], "len", len(p), "from", src)

for ip, n, fn in specs:
    status = "OK" if (ip, n) in done else "MISSING"
    print(f"  {status}  {fn}  ({ip} len={n})")
