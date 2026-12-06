"""adopt_check.py — 判定「学生当前认定的教师 IP」是否发生改挂（v2）。

v2 修正两处口径问题：
  1. 时间：从 pcapng 的 Interface Description Block 读 if_tsresol（option code 9），
     不再假设单位。pktmon etl2pcap 目前给 10^-6（微秒），早期 netsh 转出的是 10^-7。
  2. 主体：先扫出「教师角色来源」（发过 +0x08==1 的 ANNO 的源 IP），这些源发的 MESS
     不算学生自报，避免把 teacher→student 的 MESS 误当学生改挂证据。

判定依据（三条独立信号）：
  1. 学生 ANNO（tag=ANNO，+0x08==0）的目的地址 —— 它把公告单播投给谁。
  2. 学生 MESS（tag=MESS）的 +0x0C —— 抓包里恒等于它认定的教师 IP。
  3. DENT（tag=DENT）的目的地址 —— 它向谁登记。

只读脚本，不发包。
"""
import os
import struct
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from parse_signin import parse_eth_ip_udp, tag_of  # noqa: E402


def read_pcapng(path):
    """返回 (packets, res_list)。packets = [(ts_ticks, iface, raw)]，res_list[iface] = 每秒的 tick 数。"""
    data = open(path, "rb").read()
    off = 0
    res = {}
    pkts = []
    while off + 8 <= len(data):
        btype, blen = struct.unpack_from("<II", data, off)
        if blen < 12 or off + blen > len(data):
            break
        body = data[off + 8: off + blen - 4]
        if btype == 1:  # Interface Description Block
            iface_id = len(res)
            ticks = 1_000_000.0  # pcapng 默认 10^-6
            p = 8  # linktype(2) + reserved(2) + snaplen(4)
            while p + 4 <= len(body):
                code, olen = struct.unpack_from("<HH", body, p)
                val = body[p + 4: p + 4 + olen]
                if code == 0:
                    break
                if code == 9 and olen == 1:
                    v = val[0]
                    ticks = (2.0 ** (v & 0x7F)) if not (v & 0x80) else (10.0 ** (v & 0x7F))
                p += 4 + ((olen + 3) // 4) * 4
            res[iface_id] = ticks
        elif btype == 6:  # Enhanced Packet Block
            iface, ts_hi, ts_lo, cap, _orig = struct.unpack_from("<IIIII", body, 0)
            ts = (ts_hi << 32) | ts_lo
            pkts.append((ts, iface, body[20:20 + cap]))
        off += blen
    return pkts, [res.get(i, 1_000_000.0) for i in range(max(1, len(res)))]


def u32(p, off):
    return struct.unpack_from("<I", p, off)[0] if len(p) >= off + 4 else None


def ip_at(p, off):
    return ".".join(str(b) for b in p[off:off + 4]) if len(p) >= off + 4 else None


def analyse(path, spoof_ips):
    pkts, res = read_pcapng(path)
    rows = []
    for ts, iface, raw in pkts:
        r = parse_eth_ip_udp(raw)
        if not r or not r[4]:
            continue
        src, dst, sp, dp, payload = r
        sec = ts / (res[iface] if iface < len(res) else 1_000_000.0)
        rows.append((sec, src, sp, dst, dp, payload))
    if not rows:
        print(f"[{os.path.basename(path)}] 没有 UDP/IPv4 报文")
        return

    rows.sort(key=lambda r: r[0])
    t0, t1 = rows[0][0], rows[-1][0]

    # 教师角色来源：发过 +0x08==1 的 ANNO 的源 IP
    teacher_srcs = {r[1] for r in rows if tag_of(r[5]) == "ANNO" and u32(r[5], 0x08) == 1}

    print("=" * 100)
    print(f"FILE: {os.path.basename(path)}   UDP {len(rows)} 帧   跨度 {t1 - t0:.1f}s   "
          f"tsresol/iface={['%.0f' % x for x in res]}")
    tags = Counter(tag_of(r[5]) for r in rows)
    print("  tag: " + ", ".join(f"{t}x{n}" for t, n in tags.most_common(9)))
    print(f"  教师角色来源: {', '.join(sorted(teacher_srcs)) or '(无)'}")

    # 流表
    print("\n  -- 流向（tag src -> dst:dport） --")
    flows = Counter((tag_of(r[5]), r[1], r[3], r[4]) for r in rows if tag_of(r[5]) != "LANT")
    for (tag, s, d, dp), n in flows.most_common(14):
        print(f"    {tag:<5} {s:<16} -> {d}:{dp:<6} x{n}")

    # 认定教师轨迹
    events = defaultdict(list)
    for sec, src, sp, dst, dp, payload in rows:
        tag = tag_of(payload)
        if src in teacher_srcs:      # 教师发的包不算学生自报
            continue
        if tag == "ANNO" and len(payload) >= 0x18 and u32(payload, 0x08) == 0:
            events[src].append((sec, dst, "ANNO.dst"))
        elif tag == "MESS" and len(payload) >= 0x10:
            events[src].append((sec, ip_at(payload, 0x0C), "MESS+0x0C"))
        elif tag == "DENT" and len(payload) >= 0x24:
            events[src].append((sec, dst, "DENT.dst"))

    print("\n  -- 学生认定的教师轨迹 --")
    if not events:
        print("    （没有学生侧 ANNO/MESS/DENT）")
    for student in sorted(events):
        evs = sorted(events[student])
        seq = []
        for sec, teacher, why in evs:
            if not seq or seq[-1][1] != teacher:
                seq.append([sec, teacher, why, 1])
            else:
                seq[-1][3] += 1
        dest157 = sum(1 for r in rows if r[1] == student and r[3] in spoof_ips)
        print(f"\n    {student}: {len(evs)} 条证据，发往冒充 IP 的包 {dest157} 个")
        for sec, teacher, why, n in seq:
            mark = "   <<< 改挂到冒充 IP" if teacher in spoof_ips else ""
            print(f"      t+{sec - t0:8.2f}s  teacher={teacher:<16} ({why:<9} x{n}){mark}")
        print(f"      最终认定教师 = {seq[-1][1]}")

    if spoof_ips:
        inj = [r for r in rows if r[1] in spoof_ips and tag_of(r[5]) == "ANNO"]
        print(f"\n  -- 冒充方注入帧（NDIS 分层重复计数）: {len(inj)} --")
        for (d, dp), n in Counter((r[3], r[4]) for r in inj).most_common(6):
            print(f"    -> {d}:{dp} x{n}")


def main():
    files, spoof = [], set()
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--spoof-ip" and i + 1 < len(args):
            spoof.add(args[i + 1])
            i += 2
        else:
            files.append(args[i])
            i += 1
    if not files:
        print("用法: python adopt_check.py [--spoof-ip 192.168.100.157] <cap.pcapng> [...]")
        return 1
    for f in files:
        analyse(f, spoof)
    return 0


if __name__ == "__main__":
    sys.exit(main())
