"""Discover-phase traffic analysis: who talks to whom, on which multicast group, with what tag.

Read-only analysis of pktmon captures. No packets are sent by this script.
"""
import struct, sys, os, binascii, collections
from parse_signin import read_pcapng, parse_eth_ip_udp, tag_of, dump

MCAST_PREFIX = ("224.", "225.", "226.", "227.", "228.", "229.", "230.", "231.",
                "232.", "233.", "234.", "235.", "236.", "237.", "238.", "239.")


def is_mcast(ip):
    return ip.startswith(MCAST_PREFIX)


def load(path):
    pkts = read_pcapng(path)
    rows = []
    other_l4 = collections.Counter()
    for ts, iface, raw in pkts:
        r = parse_eth_ip_udp(raw)
        if not r:
            # 非 UDP/IPv4：记一下以太网类型，看有没有非 IP 的（如 ARP、LLDP）
            if len(raw) >= 14:
                et = struct.unpack_from(">H", raw, 12)[0]
                other_l4[et] += 1
            continue
        src, dst, sp, dp, payload = r
        rows.append({"t": ts, "iface": iface, "src": src, "dst": dst,
                     "sp": sp, "dp": dp, "payload": payload})
    return rows, other_l4


def report(path):
    rows, other = load(path)
    name = os.path.basename(path)
    print("=" * 108)
    print(f"FILE: {name}   UDP/IPv4 packets = {len(rows)}")
    if other:
        ets = ", ".join(f"0x{et:04x}x{n}" for et, n in other.most_common(8))
        print(f"  非 UDP/IPv4 帧: {ets}")
    if not rows:
        return

    # 时间跨度
    ts = sorted(r["t"] for r in rows)
    span = (ts[-1] - ts[0])
    print(f"  时间跨度: {span/1e9:.1f} s (ts 单位 ns, 视 pcapng 而定)")

    # 按接口分
    print("\n  -- 按采集接口 --")
    by_iface = collections.Counter(r["iface"] for r in rows)
    for iface, n in by_iface.most_common():
        srcs = sorted({r["src"] for r in rows if r["iface"] == iface})
        print(f"    iface={iface}  {n:6d} 包  本机IP候选: {', '.join(srcs[:6])}")

    # 组播 vs 单播
    mc = [r for r in rows if is_mcast(r["dst"])]
    print(f"\n  -- 组播 {len(mc)} 包 / 单播 {len(rows) - len(mc)} 包 --")

    # 组播组清单
    if mc:
        print("\n  -- 组播组 (dst) --")
        c = collections.Counter((r["dst"], r["dp"], len(r["payload"])) for r in mc)
        for (dst, dp, ln), n in sorted(c.items(), key=lambda x: -x[1]):
            senders = sorted({r["src"] for r in mc if r["dst"] == dst})
            print(f"    {dst:<16} :{dp:<6} paylen={ln:<5} x{n:<5} 发送方={', '.join(senders[:4])}")

    # 流表
    print("\n  -- 流表 (src:sport -> dst:dport, 按包数) --")
    flows = collections.Counter((r["src"], r["sp"], r["dst"], r["dp"]) for r in rows)
    for (s, sp, d, dp), n in flows.most_common(30):
        lens = sorted({len(r["payload"]) for r in rows
                       if (r["src"], r["sp"], r["dst"], r["dp"]) == (s, sp, d, dp)})
        tag = "-"
        for r in rows:
            if (r["src"], r["sp"], r["dst"], r["dp"]) == (s, sp, d, dp):
                tag = tag_of(r["payload"]); break
        print(f"    {s}:{sp:<6} -> {d}:{dp:<6} x{n:<5} paylen={lens} tag={tag!r}")

    # tag 直方图
    print("\n  -- 4 字节 tag 直方图 --")
    tags = collections.Counter(tag_of(r["payload"]) for r in rows)
    for t, n in tags.most_common(40):
        print(f"    {t!r:<12} x{n}")

    # 每个 (tag, paylen) 一份代表
    print("\n  -- 每种 (tag, payload 长度) 的代表报文 --")
    seen = {}
    for r in rows:
        k = (tag_of(r["payload"]), len(r["payload"]))
        seen.setdefault(k, r)
    for (t, ln), r in sorted(seen.items(), key=lambda x: -x[1]["t"] if False else -len(x[1]["payload"])):
        print(f"\n    {t!r} paylen={ln}  {r['src']}:{r['sp']} -> {r['dst']}:{r['dp']}")
        body = r["payload"][:64]
        print(f"      头 64B: {dump(body)}")


if __name__ == "__main__":
    for p in sys.argv[1:]:
        report(p)