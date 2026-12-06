"""Precise flow/timeline analyser for the discovery-spoof A/B captures.

pktmon writes pcapng with if_tsresol=6 (microseconds); captures/parse_signin.read_pcapng
returns the raw 64-bit tick value, so real seconds = ts / 1e6.  adopt_check.py divides by
1e7 (it was written for another exporter) and therefore reports t+ values 10x too small;
this script reports wall-clock time and true offsets.

Usage:
  python an.py [--spoof 192.168.100.157] [--student 192.168.100.198] <pcapng> [...]
"""
import os
import struct
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parse_signin import read_pcapng, parse_eth_ip_udp, tag_of  # noqa: E402

TICKS = 1e6  # microseconds per second (if_tsresol = 6)


def main():
    args = sys.argv[1:]
    spoof = "192.168.100.157"
    student = "192.168.100.198"
    files = []
    i = 0
    while i < len(args):
        if args[i] == "--spoof":
            spoof = args[i + 1]
            i += 2
        elif args[i] == "--student":
            student = args[i + 1]
            i += 2
        else:
            files.append(args[i])
            i += 1

    for path in files:
        pkts = read_pcapng(path)
        rows = []
        for ts, iface, raw in pkts:
            p = parse_eth_ip_udp(raw)
            if not p:
                continue
            src, dst, sp, dp, payload = p
            rows.append((ts, src, dst, sp, dp, payload))
        if not rows:
            print(f"{path}: no UDP")
            continue
        t0 = rows[0][0]
        wall0 = datetime.fromtimestamp(0)
        print("=" * 100)
        print(f"FILE {os.path.basename(path)}  UDP={len(rows)}  span={ (rows[-1][0]-t0)/TICKS:.1f}s")
        print(f"  start(rel)  t=0,  end t={(rows[-1][0]-t0)/TICKS:.1f}s")

        def rel(ts):
            return (ts - t0) / TICKS

        # tag flows
        flow = Counter()
        tags = Counter()
        for ts, src, dst, sp, dp, payload in rows:
            t = tag_of(payload)
            tags[t] += 1
            flow[(t, src, dst, sp, dp)] += 1
        print("  tags:", ", ".join(f"{k}x{v}" for k, v in tags.most_common(12)))

        print("  -- top flows --")
        for (t, src, dst, sp, dp), n in flow.most_common(18):
            print(f"    {t:<5} {src}:{sp} -> {dst}:{dp}  x{n}")

        # student ANNO destination over time
        evs = []
        for ts, src, dst, sp, dp, payload in rows:
            if src == student and tag_of(payload) == "ANNO":
                evs.append((rel(ts), dst))
        if evs:
            print("  -- student ANNO destinations (compressed) --")
            last = None
            start = None
            count = 0
            for t, dst in evs:
                if dst != last:
                    if last is not None:
                        print(f"    t={start:6.1f}s .. {t:6.1f}s  -> {last}  x{count}")
                    last, start, count = dst, t, 1
                else:
                    count += 1
            print(f"    t={start:6.1f}s .. {evs[-1][0]:6.1f}s  -> {last}  x{count}")

        # MESS +0x0C
        mess = Counter()
        for ts, src, dst, sp, dp, payload in rows:
            if tag_of(payload) == "MESS" and len(payload) >= 0x10:
                mess[(src, ".".join(str(b) for b in payload[0x0C:0x10]))] += 1
        if mess:
            print("  -- MESS +0x0C (who the sender thinks the teacher is) --")
            for (src, ip), n in mess.most_common():
                print(f"    {src} -> teacher={ip}  x{n}")

        # DENT targets
        dent = Counter()
        for ts, src, dst, sp, dp, payload in rows:
            if tag_of(payload) == "DENT":
                dent[(src, f"{dst}:{dp}")] += 1
        if dent:
            print("  -- DENT targets --")
            for (src, target), n in dent.most_common():
                print(f"    {src} -> {target}  x{n}")

        # injected frames
        inj = [r for r in rows if r[1] == spoof]
        if inj:
            print(f"  -- frames sourced from {spoof}: {len(inj)} "
                  f"(t={rel(inj[0][0]):.1f}s .. {rel(inj[-1][0]):.1f}s) --")
            for k, n in Counter(f"{r[2]}:{r[4]}" for r in inj).most_common(5):
                print(f"    -> {k} x{n}")
        to_spoof = [r for r in rows if r[2] == spoof]
        print(f"  -- frames destined to {spoof}: {len(to_spoof)} --")
        if to_spoof:
            for k, n in Counter(f"{r[1]}:{r[3]}->{r[4]}" for r in to_spoof).most_common(5):
                print(f"    {k} x{n}")
        to_teacher = Counter()
        for r in rows:
            if r[2] == "192.168.100.108":
                to_teacher[(r[1], tag_of(r[5]), r[4])] += 1
        print(f"  -- frames destined to 192.168.100.108: {sum(to_teacher.values())} --")
        for (src, t, dp), n in to_teacher.most_common(8):
            print(f"    {src} {t} -> :{dp} x{n}")

        # 5s bins of student traffic
        bins = defaultdict(Counter)
        for ts, src, dst, sp, dp, payload in rows:
            if src == student:
                bins[int(rel(ts) // 5) * 5][tag_of(payload)] += 1
        if bins:
            print("  -- student egress per 5s bin --")
            for b in sorted(bins):
                s = ", ".join(f"{k}:{v}" for k, v in bins[b].most_common())
                print(f"    t={b:3d}-{b+5:3d}s  {s}")


if __name__ == "__main__":
    main()
