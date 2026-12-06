#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""极域 5512 发现期教师应答器（discovery responder）

原理（2026-12-06 抓包实证）：
    * 教师每 ~250 ms 向 225.2.2.1:5512 组播 72 字节 ANNO，+0x08=1（教师角色），+0x14=教师 IPv4。
    * 学生启动后向**它记住的教师 IP**:5512 单播 72 字节 ANNO，+0x08=0（学生角色），+0x14=学生 IPv4。
    * 学生随后发 90 字节 MESS，+0x0C = 它当前认的教师 IPv4。
      ⇒ **MESS +0x0C 变成我方 IP，就是"改挂成功"的硬判据。**

本工具：监听 5512，收到学生 ANNO(role=0) 就用教师 ANNO 回它，
        +0x14 写 -AdvertiseIp（我方 IP），并持续周期重发，直到学生改挂或超时。

用法：
    python discovery_responder.py --advertise 192.168.100.142 --bind 0.0.0.0 \
        --multicast 225.2.2.1 --iface 192.168.100.142 --interval 0.25 --seconds 90 --log out.csv
"""

import argparse
import os
import socket
import struct
import sys
import time

TEACHER_ANNO_TEMPLATE = bytes.fromhex(
    "414e4e4f01000000010000000000000000000000c0a8646cd07af00b00000000"
    "d07af00b01000000d9d03b5ad86c1900e07af00bfc3e1900f83e19006c5f1900"
    "0600000000000000"
)


def build_teacher_anno(ip: str) -> bytes:
    if len(TEACHER_ANNO_TEMPLATE) != 72:
        raise ValueError("ANNO 模板长度不是 72")
    pkt = bytearray(TEACHER_ANNO_TEMPLATE)
    pkt[0x08:0x0C] = struct.pack("<I", 1)          # 教师角色
    pkt[0x14:0x18] = socket.inet_aton(ip)          # 教师 IPv4
    return bytes(pkt)


def selftest() -> int:
    ok = fail = 0
    p = build_teacher_anno("192.168.100.142")
    checks = [
        ("LEN==72", len(p) == 72),
        ("TAG==ANNO", p[:4] == b"ANNO"),
        ("ROLE==1", struct.unpack_from("<I", p, 0x08)[0] == 1),
        ("IP=142", p[0x14:0x18] == socket.inet_aton("192.168.100.142")),
        ("VER==1", struct.unpack_from("<I", p, 0x04)[0] == 1),
    ]
    for name, cond in checks:
        print(("PASS " if cond else "FAIL ") + name)
        ok += 1 if cond else 0
        fail += 0 if cond else 1
    # 与学生 ANNO 对拍：角色位必须不同
    stu = bytes.fromhex(
        "414e4e4f01000000000000000000000000000000c0a864a5000000000000000001"
        "00ff00000000000000000000000000000000000000000000000000000000000000000000000000"
    )
    cond = len(stu) == 72 and struct.unpack_from("<I", stu, 0x08)[0] == 0
    print(("PASS " if cond else "FAIL ") + "STUDENT_ANNO role==0")
    ok += 1 if cond else 0
    fail += 0 if cond else 1
    print("SUMMARY PASS=%d FAIL=%d" % (ok, fail))
    return 0 if fail == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--advertise", default="192.168.100.142")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5512)
    ap.add_argument("--multicast", default="225.2.2.1")
    ap.add_argument("--iface", default="192.168.100.142")
    ap.add_argument("--interval", type=float, default=0.25)
    ap.add_argument("--seconds", type=int, default=90)
    ap.add_argument("--log", default="")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()

    anno = build_teacher_anno(args.advertise)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((args.bind, args.port))
    except OSError as e:
        print("BIND-FAILED %s:%d %s" % (args.bind, args.port, e))
        return 2
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     socket.inet_aton(args.multicast) + socket.inet_aton(args.iface))
    except OSError as e:
        print("[warn] join %s on %s 失败: %s" % (args.multicast, args.iface, e))
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(args.iface))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    except OSError as e:
        print("[warn] multicast if 设置失败: %s" % e)
    s.settimeout(0.1)
    print("LISTEN=%s:%d advertise=%s mcast=%s iface=%s" % (args.bind, args.port, args.advertise, args.multicast, args.iface), flush=True)

    logf = None
    if args.log:
        logf = open(args.log, "a", encoding="utf-8")
        logf.write("Time,Kind,Peer,Len,Tag,Role,Off14,Off0C,Note\n")
        logf.flush()

    def log(kind, peer, ln, tag, role, off14, off0c, note):
        line = "%s,%s,%s,%d,%s,%s,%s,%s,%s" % (
            time.strftime("%H:%M:%S"), kind, peer, ln, tag, role, off14, off0c, note)
        print(line, flush=True)
        if logf:
            logf.write(line + "\n")
            logf.flush()

    t0 = time.time()
    peers = {}
    last_mc = last_uni = 0.0
    n_anno_mc = n_anno_uni = n_rx_anno = n_rx_mess = n_rx_other = 0
    hit = False
    while time.time() - t0 < args.seconds:
        now = time.time()
        if now - last_mc >= args.interval:
            try:
                s.sendto(anno, (args.multicast, args.port))
                n_anno_mc += 1
            except OSError as e:
                print("MC-SEND-FAIL %s" % e, flush=True)
            last_mc = now
        if peers and now - last_uni >= args.interval:
            for peer in list(peers):
                try:
                    s.sendto(anno, peer)
                    n_anno_uni += 1
                except OSError:
                    pass
            last_uni = now
        try:
            data, addr = s.recvfrom(4096)
        except socket.timeout:
            continue
        if addr[0].startswith("192.168.100.") and addr == (args.advertise, addr[1]):
            continue
        tag = data[:4].decode("latin1", "replace")
        role = struct.unpack_from("<I", data, 0x08)[0] if len(data) >= 0x0C else -1
        off14 = ".".join(str(b) for b in data[0x14:0x18]) if len(data) >= 0x18 else ""
        off0c = ".".join(str(b) for b in data[0x0C:0x10]) if len(data) >= 0x10 else ""
        peer = "%s:%d" % addr
        if tag == "ANNO" and role == 0:
            n_rx_anno += 1
            peers[addr] = time.time()
            log("RX_ANNO_STUDENT", peer, len(data), tag, role, off14, off0c, "replied")
            try:
                s.sendto(anno, addr)
                n_anno_uni += 1
            except OSError as e:
                print("UNI-SEND-FAIL %s" % e, flush=True)
        elif tag == "MESS":
            n_rx_mess += 1
            note = "SWITCHED" if off0c == args.advertise else "still-other"
            if off0c == args.advertise:
                hit = True
            log("RX_MESS", peer, len(data), tag, role, off14, off0c, note)
        else:
            n_rx_other += 1
            log("RX_OTHER", peer, len(data), tag, role, off14, off0c, "")
    s.close()
    if logf:
        logf.close()
    print("SUMMARY ANNO_MC=%d ANNO_UNI=%d RX_ANNO=%d RX_MESS=%d OTHER=%d SWITCHED=%s"
          % (n_anno_mc, n_anno_uni, n_rx_anno, n_rx_mess, n_rx_other, hit), flush=True)
    return 0 if hit else 1


if __name__ == "__main__":
    sys.exit(main())