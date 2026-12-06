# -*- coding: utf-8 -*-
"""组播向量实验（mc-vector）判读。

针对一次注入（源 .165，组播 225.2.2.1:5512 ANNO + 224.50.50.42:4705 OONC）回答四问：
  1. 抓包里有没有 .165 -> 225.2.2.1:5512 的 ANNO，且 +0x14 == 注入 IP？
  2. 有没有 .165 -> 224.50.50.42:4705 的 OONC，且 +0x1C == 注入 IP？
  3. 学生（.198）有没有把任何 ANNO/MESS/DENT 发给注入 IP？
  4. 学生认定的教师有没有变（ANNO 目的 / MESS +0x0C / DENT 目的 三路互证）？

时间戳：pktmon 导出 pcapng 的 if_tsresol=6（微秒），本脚本按 1e6 归一。

用法：
  python mc_an.py --spoof 192.168.100.165 --student 192.168.100.198 <pcapng> [...]
"""
import os
import struct
import sys
from collections import Counter, OrderedDict
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from parse_signin import read_pcapng, parse_eth_ip_udp, tag_of  # noqa: E402

TICKS = 1e6  # if_tsresol = 6


def ip_at(p, off):
    if len(p) < off + 4:
        return None
    return ".".join(str(b) for b in p[off:off + 4])


def main():
    args = sys.argv[1:]
    spoof = "192.168.100.165"
    student = "192.168.100.198"
    files = []
    i = 0
    while i < len(args):
        if args[i] == "--spoof":
            spoof = args[i + 1]; i += 2
        elif args[i] == "--student":
            student = args[i + 1]; i += 2
        else:
            files.append(args[i]); i += 1

    for path in files:
        pkts = read_pcapng(path)
        rows = []
        for ts, iface, raw in pkts:
            r = parse_eth_ip_udp(raw)
            if not r:
                continue
            src, dst, sp, dp, payload = r
            rows.append((ts, src, dst, sp, dp, payload))
        print("=" * 96)
        print("FILE %s" % os.path.basename(path))
        if not rows:
            print("  no UDP/IPv4 packets")
            continue
        t0 = min(r[0] for r in rows)
        span = (max(r[0] for r in rows) - t0) / TICKS
        wall = datetime.fromtimestamp(t0 / TICKS)
        print("  udp=%d  span=%.1fs  start(wall)=%s" % (len(rows), span, wall.strftime("%Y-%m-%d %H:%M:%S")))

        # ---- Q1/Q2 注入帧 ----
        anno_mc = []      # .165 -> 225.2.2.1:5512, tag ANNO
        anno_ok = []      # 且 +0x14 == spoof
        oonc_mc = []      # .165 -> 224.50.50.42:4705, tag OONC
        oonc_ok = []      # 且 +0x1C == spoof
        for ts, src, dst, sp, dp, p in rows:
            tag = tag_of(p)
            if src == spoof and tag == "ANNO" and dst == "225.2.2.1" and dp == 5512:
                anno_mc.append((ts, len(p), ip_at(p, 0x14)))
                if ip_at(p, 0x14) == spoof:
                    anno_ok.append(ts)
            if src == spoof and tag == "OONC" and dst == "224.50.50.42" and dp == 4705:
                oonc_mc.append((ts, len(p), ip_at(p, 0x1C)))
                if ip_at(p, 0x1C) == spoof:
                    oonc_ok.append(ts)
        print("  Q1 ANNO .165->225.2.2.1:5512 : %d 帧；其中 +0x14==%s 的 %d 帧" %
              (len(anno_mc), spoof, len(anno_ok)))
        if anno_mc:
            c = Counter((l, a) for _, l, a in anno_mc)
            print("     长度/+0x14 分布: %s" % ", ".join("len=%d,+0x14=%s x%d" % (l, a, n) for (l, a), n in c.most_common(6)))
        print("  Q2 OONC .165->224.50.50.42:4705: %d 帧；其中 +0x1C==%s 的 %d 帧" %
              (len(oonc_mc), spoof, len(oonc_ok)))
        if oonc_mc:
            c = Counter((l, a) for _, l, a in oonc_mc)
            print("     长度/+0x1C 分布: %s" % ", ".join("len=%d,+0x1C=%s x%d" % (l, a, n) for (l, a), n in c.most_common(6)))

        # ---- Q3 学生发往注入 IP 的包 ----
        to_spoof = [(ts, s, d, sp, dp, tag_of(p)) for ts, s, d, sp, dp, p in rows if d == spoof]
        tagc = Counter(t for _, _, _, _, _, t in to_spoof)
        print("  Q3 目的 == %s 的包: %d  %s" % (spoof, len(to_spoof), dict(tagc)))
        key3 = [r for r in to_spoof if r[5] in ("ANNO", "MESS", "DENT")]
        print("     其中 ANNO/MESS/DENT（改挂判据）: %d" % len(key3))
        if key3:
            for r in key3[:10]:
                print("       t=%+.1fs %s:%d -> %s:%d %s" % ((r[0] - t0) / TICKS, r[1], r[3], r[2], r[4], r[5]))

        # ---- 学生侧其它任何指向 spoof 的痕迹（含非 UDP 已在上层过滤，这里看的是任意 tag）----
        # ---- Q4 学生认定的教师轨迹 ----
        evs = OrderedDict()
        for ts, src, dst, sp, dp, p in rows:
            if src != student:
                continue
            tag = tag_of(p)
            rel = (ts - t0) / TICKS
            if tag == "ANNO":
                key = ("anno_dst", dst)
            elif tag == "MESS":
                key = ("mess_0x0c", ip_at(p, 0x0C))
            elif tag == "DENT":
                key = ("dent_dst", dst)
            else:
                continue
            if key not in evs:
                evs[key] = [0, rel, rel]
            evs[key][0] += 1
            evs[key][2] = rel
        print("  Q4 学生侧教师认定证据:")
        if not evs:
            print("     （窗口内没有 %s 的 ANNO/MESS/DENT）" % student)
        for (kind, val), (n, first, last) in sorted(evs.items()):
            print("     %-11s -> %-15s x%-4d 首次 t=%+.1fs 末次 t=%+.1fs%s" %
                  (kind, val, n, first, last, "   <== 不是 .108" if val not in ("192.168.100.108",) else ""))

        # ---- 全部流向概览 ----
        flow = Counter()
        for ts, src, dst, sp, dp, p in rows:
            flow[(src, dst, dp, tag_of(p))] += 1
        print("  -- 前 12 条流向 --")
        for (src, dst, dp, tag), n in flow.most_common(12):
            print("     %-15s -> %-15s:%-5d %-5s x%d" % (src, dst, dp, tag, n))


if __name__ == "__main__":
    main()
