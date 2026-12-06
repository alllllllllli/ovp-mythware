"""analyze_drain.py — channel_drain 抓包的权威分析（只读）。

两个必须知道的事实（2026-12-06 在 192.168.100.165 实测）：
  * pktmon 每帧重复 4 份，副本时间戳只差几微秒，**不能用时间戳精确相等去重**；
  * CANC 的负载会在两三次重发之间完全重复（不是每包都变），所以**只按 payload 哈希去重
    会把真实重发也吞掉**。
  正确做法：同 (tag, 五元组, 长度, payload 哈希) 且距上一次保留帧 ≤50 ms 才判为跨层重复；
  同一负载真正重发的最小间隔 ≥1 s，50 ms 窗口不会误吞。

  * pktmon 在 miniport 抓包，**入站包被 Windows 防火墙丢掉也仍然会出现在抓包里**。
    所以「阻断期间 CANC 仍可见」当且仅当 = 抓包位置在 WFP 之前，不代表学生协议栈收到了。
    判断学生是否真的没收到，只能看应用层行为（KACA / WACA / DENT）。

用法：
  python analyze_drain.py <pcapng> [--phases phases.csv] [--csv out.csv]
"""
import sys
import os
import csv
import hashlib
import collections
import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))
from captures.pcapng_tool import parse_pcapng, eth_parse, parse_ipv4, parse_udp  # noqa: E402

DUP_WINDOW_US = 50000


def dedupe_events(path, port=4705):
    ifaces, pkts = parse_pcapng(path)
    kept = []
    lastts = {}
    raw = 0
    for t, iface, pkt in pkts:
        lt = ifaces[iface] if iface < len(ifaces) else 1
        et, l3, _ = eth_parse(pkt, lt)
        if et != 0x0800:
            continue
        ip = parse_ipv4(l3)
        if not ip or ip['proto'] != 17:
            continue
        u = parse_udp(ip['l4'])
        if not u:
            continue
        if port not in (u['sport'], u['dport']):
            continue
        raw += 1
        pay = u['payload']
        tag = pay[:4].decode('latin1') if len(pay) >= 4 else ''
        key = (tag, ip['src'], u['sport'], ip['dst'], u['dport'], len(pay),
               hashlib.sha1(pay).hexdigest())
        prev = lastts.get(key)
        if prev is not None and t - prev <= DUP_WINDOW_US:
            kept[-1]['n'] += 1
            continue
        lastts[key] = t
        kept.append({'t': t, 'tag': tag, 'src': ip['src'], 'sport': u['sport'],
                     'dst': ip['dst'], 'dport': u['dport'], 'len': len(pay), 'n': 1})
    return kept, raw


def iso(us):
    return datetime.datetime.fromtimestamp(us / 1e6).strftime('%H:%M:%S.%f')[:-3]


def utc_iso(us):
    return datetime.datetime.fromtimestamp(us / 1e6, datetime.timezone.utc).strftime(
        '%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'


def intervals(evs):
    ts = [e['t'] for e in evs]
    if len(ts) < 2:
        return None
    d = [(ts[i + 1] - ts[i]) / 1000.0 for i in range(len(ts) - 1)]
    ds = sorted(d)
    return {'n': len(ts), 'mean': sum(d) / len(d), 'med': ds[len(ds) // 2],
            'min': ds[0], 'max': ds[-1]}


def phase_of(us, t0, t1):
    if t0 is None or t1 is None:
        return '?'
    if us < t0:
        return 'PRE'
    if us < t1:
        return 'HOLD'
    return 'POST'


def load_phases(path):
    t0 = t1 = None
    if not path or not os.path.exists(path):
        return t0, t1
    with open(path, newline='', encoding='utf-8-sig') as f:
        for row in csv.DictReader(f):
            kind = row.get('Kind', '')
            if kind not in ('RULE_ADD', 'RULE_DEL'):
                continue
            for tok in (row.get('Note', '') + ' ').replace(';', ' ').split():
                if tok.startswith('t0=') or tok.startswith('t1='):
                    ts = tok[3:].rstrip(',;')
                    dt = datetime.datetime.strptime(ts, '%Y-%m-%dT%H:%M:%S.%fZ')
                    us = int(dt.replace(tzinfo=datetime.timezone.utc).timestamp() * 1e6)
                    if kind == 'RULE_ADD':
                        t0 = us
                    else:
                        t1 = us
    return t0, t1


def main():
    opts = {}
    pos = []
    for a in sys.argv[1:]:
        if a.startswith('--'):
            k, _, v = a[2:].partition('=')
            opts[k] = v
        else:
            pos.append(a)
    if not pos:
        print(__doc__)
        return 2
    path = pos[0]
    ev, raw = dedupe_events(path)
    print(f"== {os.path.basename(path)}")
    print(f"   UDP4705 frames={raw}  distinct={len(ev)}  dup_copies={raw - len(ev)}")
    if not ev:
        return 1
    print(f"   window {iso(ev[0]['t'])} .. {iso(ev[-1]['t'])}  ({(ev[-1]['t'] - ev[0]['t']) / 1e6:.2f}s)")

    print("\n   tag   src             sport  dst             dport  count  mean-ms  med-ms  min-ms  max-ms")
    groups = collections.OrderedDict()
    for e in ev:
        k = (e['tag'], e['src'], e['sport'], e['dst'], e['dport'])
        groups.setdefault(k, []).append(e)
    for k, evs in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        st = intervals(evs)
        fmt = lambda v: f"{v:.1f}" if st else '-'
        print("   %-5s %-15s %-6d %-15s %-6d %5d  %7s %7s %7s %7s" % (
            k[0], k[1], k[2], k[3], k[4], len(evs),
            fmt(st and st['mean']), fmt(st and st['med']), fmt(st and st['min']), fmt(st and st['max'])))

    t0, t1 = load_phases(opts.get('phases'))
    if t0:
        print(f"\n   RULE_ADD(t0) = {iso(t0)} local / {utc_iso(t0)}")
    if t1:
        print(f"   RULE_DEL(t1) = {iso(t1)} local / {utc_iso(t1)}  (记录点在删除+netsh 校验之后，实际解封更早)")
    if t0 and t1:
        print(f"   nominal hold = {(t1 - t0) / 1e6:.2f}s")

    print("\n   阶段矩阵（4 字节 tag × PRE/HOLD/POST）")
    tags = sorted({e['tag'] for e in ev})
    print("   %-6s %6s %6s %6s" % ('tag', 'PRE', 'HOLD', 'POST'))
    for tg in tags:
        c = collections.Counter(phase_of(e['t'], t0, t1) for e in ev if e['tag'] == tg)
        print("   %-6s %6d %6d %6d" % (tg, c['PRE'], c['HOLD'], c['POST']))

    print("\n   关键 tag 的时间线")
    for tg in ('CANC', 'OONC', 'DENT', 'SRNT', 'LANT', 'KACA', 'WACA'):
        evs = [e for e in ev if e['tag'] == tg]
        if not evs:
            print(f"   {tg}: n=0")
            continue
        st = intervals(evs)
        msg = f"   {tg}: n={len(evs)} first={iso(evs[0]['t'])} last={iso(evs[-1]['t'])}"
        if st:
            msg += f"  mean={st['mean']:.0f}ms med={st['med']:.0f}ms max={st['max']:.0f}ms"
        print(msg)
        if len(evs) >= 2:
            gaps = [((evs[i + 1]['t'] - evs[i]['t']) / 1000.0, evs[i]['t'], evs[i + 1]['t'])
                    for i in range(len(evs) - 1)]
            g = max(gaps, key=lambda x: x[0])
            others = len([e for e in ev if g[1] < e['t'] < g[2] and e['tag'] != tg])
            print(f"        maxgap={g[0]:.0f}ms  {iso(g[1])} -> {iso(g[2])}  (同窗口其它 tag 事件={others})")

    print("\n   握手帧逐条")
    for e in ev:
        if e['tag'] in ('KACA', 'WACA'):
            print(f"   {iso(e['t'])}  {e['tag']}  {e['src']}:{e['sport']} -> {e['dst']}:{e['dport']}"
                  f"  len={e['len']}  copies={e['n']}  phase={phase_of(e['t'], t0, t1)}")

    out = opts.get('csv')
    if out:
        with open(out, 'w', newline='', encoding='utf-8-sig') as f:
            w = csv.writer(f)
            w.writerow(['LocalTime', 'UtcIso', 'Us', 'Tag', 'Src', 'Sport', 'Dst', 'Dport',
                        'PayLen', 'Copies', 'Phase'])
            for e in ev:
                w.writerow([iso(e['t']), utc_iso(e['t']), e['t'], e['tag'], e['src'], e['sport'],
                            e['dst'], e['dport'], e['len'], e['n'], phase_of(e['t'], t0, t1)])
        print(f"\n   CSV -> {out}")
    return 0


if __name__ == '__main__':
    sys.exit(main())
