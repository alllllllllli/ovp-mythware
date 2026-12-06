"""Check the payload size distribution of teacher ANNO frames (expect 72 B) in a pktmon pcapng."""
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from parse_signin import read_pcapng, parse_eth_ip_udp, tag_of  # noqa: E402


def main():
    path = sys.argv[1]
    pkts = read_pcapng(path)
    rows = []
    for ts, iface, raw in pkts:
        p = parse_eth_ip_udp(raw)
        if not p:
            continue
        src, dst, sp, dp, payload = p
        rows.append((ts, src, dst, sp, dp, payload))
    if not rows:
        print("no UDP")
        return
    t0 = rows[0][0]
    span = (rows[-1][0] - t0) / 1e6
    print(f"span={span:.1f}s udp={len(rows)}")
    teacher_anno = [r for r in rows if r[1] == "192.168.100.108" and r[2] == "225.2.2.1" and r[4] == 5512 and tag_of(r[5]) == "ANNO"]
    sizes = Counter(len(r[5]) for r in teacher_anno)
    print(f"teacher ANNO to 225.2.2.1:5512 = {len(teacher_anno)} frames, sizes={dict(sizes)}, rate={len(teacher_anno)/span:.2f}/s")
    if teacher_anno:
        print(f"first={teacher_anno[0][0]/1e6:.3f}s last={teacher_anno[-1][0]/1e6:.3f}s")
        body = teacher_anno[0][5]
        print("first frame hex:", body.hex())
        print("+0x14..0x17 =", ".".join(str(b) for b in body[0x14:0x18]))
    for src, dst, dp, n in Counter((r[1], r[2], r[4]) for r in rows).most_common(12):
        print(f"  {src} -> {dst}:{dp} x{n}")


if __name__ == "__main__":
    main()
