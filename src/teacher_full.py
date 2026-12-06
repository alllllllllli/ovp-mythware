#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""极域"完整教师"模拟器：5512 发现应答 + 4705 通道公告（组播） 二合一。

起因（2026-12-06 实测）：
    单独跑 5512 应答器、单独跑 4705 单播 CANC，学生（192.168.100.165）都完全不回应；
    而真教师 TeacherMain 在跑时，学生启动后会主动向教师 IP:5512 单播 ANNO(role=0)，
    随后发 MESS（+0x0C=它认的教师 IP）。
    真教师同时在做的事，除了 5512 ANNO，还有 4705 上每 ~1 s 的 CANC + OONC 组播到 224.50.50.42。
    本工具把这些全做齐，用来验证"学生是否要求教师的多路心跳同时存在"。

用法：
    python teacher_full.py --teacher-ip 192.168.100.142 --iface 192.168.100.142 \
        --target 192.168.100.165 --seconds 180 --log out.csv
    python teacher_full.py --selftest
"""

import argparse
import os
import random
import socket
import struct
import sys
import time

ANNO_TEACHER = bytes.fromhex(
    "414e4e4f01000000010000000000000000000000c0a8646cd07af00b00000000"
    "d07af00b01000000d9d03b5ad86c1900e07af00bfc3e1900f83e19006c5f1900"
    "0600000000000000"
)
CANC_TEACHER = bytes.fromhex(
    "43414e430000010054000000196d6af9295bb946ab958a143ecddc2601000400c0a8646c"
    "01000000010000006a0073000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000000000000"
).ljust(112, b"\x00")[:112]
OONC_TEACHER = bytes.fromhex(
    "4f4f4e430000010010000000196d6af9295bb946ab958a143ecddc26c0a8646c01000000"
    "01000000b0010000"
)

GROUP_DISC = "225.2.2.1"
GROUP_CHAN = "224.50.50.42"
PORT = 5512
PORT_CH = 4705


def patch_ip(pkt: bytearray, ip: str) -> bytes:
    pkt[0x14:0x18] = socket.inet_aton(ip) if pkt[:4] == b"ANNO" else pkt[0x14:0x18]
    return bytes(pkt)


def build_anno(ip: str) -> bytes:
    p = bytearray(ANNO_TEACHER)
    p[0x08:0x0C] = struct.pack("<I", 1)
    p[0x14:0x18] = socket.inet_aton(ip)
    return bytes(p)


def build_canc(ip: str) -> bytes:
    p = bytearray(CANC_TEACHER)
    p[0x0C:0x1C] = bytes(random.getrandbits(8) for _ in range(16))
    p[0x20:0x24] = socket.inet_aton(ip)
    return bytes(p)


def build_oonc(ip: str) -> bytes:
    p = bytearray(OONC_TEACHER)
    p[0x14:0x18] = socket.inet_aton(ip)
    return bytes(p)


def selftest() -> int:
    ok = fail = 0
    a, c, o = build_anno("192.168.100.142"), build_canc("192.168.100.142"), build_oonc("192.168.100.142")
    for name, cond in [
        ("ANNO len72", len(a) == 72),
        ("ANNO tag", a[:4] == b"ANNO"),
        ("ANNO role1", struct.unpack_from("<I", a, 0x08)[0] == 1),
        ("ANNO ip", a[0x14:0x18] == socket.inet_aton("192.168.100.142")),
        ("CANC len112", len(c) == 112),
        ("CANC tag", c[:4] == b"CANC"),
        ("CANC ip", c[0x20:0x24] == socket.inet_aton("192.168.100.142")),
        ("OONC len44", len(o) == 44),
        ("OONC tag", o[:4] == b"OONC"),
        ("OONC ip", o[0x14:0x18] == socket.inet_aton("192.168.100.142")),
    ]:
        print(("PASS " if cond else "FAIL ") + name)
        ok += 1 if cond else 0
        fail += 0 if cond else 1
    print("SUMMARY PASS=%d FAIL=%d" % (ok, fail))
    return 0 if fail == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--teacher-ip", default="192.168.100.142")
    ap.add_argument("--iface", default="192.168.100.142")
    ap.add_argument("--target", default="192.168.100.165")
    ap.add_argument("--seconds", type=int, default=180)
    ap.add_argument("--interval", type=float, default=0.5)
    ap.add_argument("--log", default="")
    ap.add_argument("--send-from-ephemeral", action="store_true",
                    help="像真教师一样：监听绑 5512/4705，但发送走独立临时端口")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()

    anno, canc, oonc = build_anno(args.teacher_ip), build_canc(args.teacher_ip), build_oonc(args.teacher_ip)

    # 5512：发现通道（既组播 ANNO，也收学生 ANNO/MESS）
    sd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sd.bind((args.teacher_ip, PORT))
    sd.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                  socket.inet_aton(GROUP_DISC) + socket.inet_aton(args.iface))
    sd.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(args.iface))
    sd.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    sd.settimeout(0.05)

    # 4705：通道路由（组播 CANC + OONC，也收学生 KACA）
    sc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sc.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sc.bind((args.teacher_ip, PORT_CH))
    sc.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                  socket.inet_aton(GROUP_CHAN) + socket.inet_aton(args.iface))
    sc.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(args.iface))
    sc.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    sc.settimeout(0.05)

    # 真教师的行为：5512/4705 只用于收；发送走独立临时端口（抓包实测 55871 / 55870）。
    if args.send_from_ephemeral:
        def mk_tx():
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((args.teacher_ip, 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(args.iface))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            return s
        sd_tx = mk_tx()
        sc_tx = mk_tx()
        tx_anno_port = sd_tx.getsockname()[1]
        tx_chan_port = sc_tx.getsockname()[1]
    else:
        sd_tx, sc_tx = sd, sc
        tx_anno_port = tx_chan_port = 0

    print("TEACHER=%s iface=%s target=%s tx_anno_port=%d tx_chan_port=%d" %
          (args.teacher_ip, args.iface, args.target, tx_anno_port, tx_chan_port), flush=True)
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
    last = 0.0
    n_anno = n_canc = n_oonc = 0
    peers = {}
    hit = False
    while time.time() - t0 < args.seconds:
        now = time.time()
        if now - last >= args.interval:
            try:
                sd_tx.sendto(anno, (GROUP_DISC, PORT)); n_anno += 1
            except OSError as e:
                print("ANNO-FAIL %s" % e, flush=True)
            try:
                sc_tx.sendto(oonc, (GROUP_CHAN, PORT_CH)); n_oonc += 1
                sc_tx.sendto(canc, (GROUP_CHAN, PORT_CH)); n_canc += 1
            except OSError as e:
                print("CANC-FAIL %s" % e, flush=True)
            for peer in list(peers):
                try:
                    sd_tx.sendto(anno, peer)
                except OSError:
                    pass
            last = now
        for sock, name in ((sd, "d"), (sc, "c")):
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            if not data:
                continue
            tag = data[:4].decode("latin1", "replace")
            role = struct.unpack_from("<I", data, 0x08)[0] if len(data) >= 0x0C else -1
            off14 = ".".join(str(b) for b in data[0x14:0x18]) if len(data) >= 0x18 else ""
            off0c = ".".join(str(b) for b in data[0x0C:0x10]) if len(data) >= 0x10 else ""
            peer = "%s:%d" % addr
            if tag == "ANNO" and role == 0:
                peers[addr] = now
                log("RX_ANNO_STUDENT", peer, len(data), tag, role, off14, off0c, "d")
            elif tag == "MESS":
                note = "SWITCHED" if off0c == args.teacher_ip else "other"
                if off0c == args.teacher_ip:
                    hit = True
                log("RX_MESS", peer, len(data), tag, role, off14, off0c, note)
            elif tag == "KACA":
                log("RX_KACA", peer, len(data), tag, role, off14, off0c, "channel")
                w = bytearray(36)
                w[0:4] = b"WACA"
                struct.pack_into("<H", w, 4, 0)
                struct.pack_into("<H", w, 6, 1)
                struct.pack_into("<I", w, 8, 8)
                w[0x0C:0x1C] = data[0x0C:0x1C]
                struct.pack_into("<I", w, 0x1C, struct.unpack("<I", socket.inet_aton(args.teacher_ip))[0])
                struct.pack_into("<I", w, 0x20, 1)
                try:
                    sc_tx.sendto(bytes(w), addr)
                    log("TX_WACA", peer, 36, "WACA", -1, "", "", "ok")
                except OSError as e:
                    log("TX_WACA", peer, 0, "WACA", -1, "", "", "fail:%s" % e)
            else:
                log("RX_OTHER", peer, len(data), tag, role, off14, off0c, name)
    sd.close(); sc.close()
    if args.send_from_ephemeral:
        sd_tx.close(); sc_tx.close()
    if logf:
        logf.close()
    print("SUMMARY ANNO=%d CANC=%d OONC=%d SWITCHED=%s" % (n_anno, n_canc, n_oonc, hit), flush=True)
    return 0 if hit else 1


if __name__ == "__main__":
    sys.exit(main())