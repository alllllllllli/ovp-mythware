"""dump_kaca.py — 从抓包里捞 KACA / WACA / CANC / NANC 的代表帧，用于实现通道握手。

只读分析。
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from parse_signin import parse_eth_ip_udp, tag_of, dump  # noqa: E402

spec = importlib.util.spec_from_file_location("ac", os.path.join(HERE, "adopt_check.py"))
ac = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ac)

TARGETS = ("KACA", "WACA", "CANC", "NANC", "LOGI", "LOGO", "LPNT")


def scan(path, seen):
    pkts, res = ac.read_pcapng(path)
    n = 0
    for ts, iface, raw in pkts:
        r = parse_eth_ip_udp(raw)
        if not r:
            continue
        src, dst, sp, dp, pay = r
        t = tag_of(pay)
        if t in TARGETS:
            n += 1
            key = (t, len(pay))
            if key not in seen:
                seen[key] = (os.path.basename(path), src, sp, dst, dp, dump(pay))
    return n


def main():
    files = sys.argv[1:]
    if not files:
        print(__doc__)
        return 1
    seen = {}
    for f in files:
        n = scan(f, seen)
        print(f"[{os.path.basename(f)}] 命中 {n}")
    for (tag, ln), v in sorted(seen.items()):
        print(f"\n{tag} len={ln}   {v[1]}:{v[2]} -> {v[3]}:{v[4]}   (from {v[0]})")
        print("   ", v[5])
    return 0


if __name__ == "__main__":
    sys.exit(main())
