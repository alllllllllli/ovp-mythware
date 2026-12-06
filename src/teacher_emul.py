#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""极域 4705 教师端模拟器（最小集）：同一个 socket 既发 CANC、又回 WACA。

为什么必须同 socket：
    真实教师的 CANC 源端口是固定值（如 57927 / 49605），学生的 KACA 也发回那个端口。
    前面所有实验都用临时端口发 CANC，学生一次都没回；本工具把源端口固定成 4705 或指定值，
    用来验证"源端口是否也是门禁的一部分"。

用法：
    python teacher_emul.py --hex-file real_canc.hex --bind 192.168.100.108 --port 4705 \
        --target 192.168.100.165 --interval 0.5 --seconds 40 --log out.csv
    python teacher_emul.py ... --dry-run      # 只打印将要发送的 CANC

判据：
    RX_KACA  学生的 KACA（说明它把我们当教师并建了通道）
    TX_WACA  我们的应答
    RX_OTHER 学生其它报文（DENT/LANT 等，说明它把业务也发给我们了）
"""

import argparse
import random
import socket
import struct
import sys
import time


def ip2u32(s):
    return struct.unpack("<I", socket.inet_aton(s))[0]


def build_waca(kaca: bytes, teacher_ip: str, channel: int) -> bytes:
    pkt = bytearray(36)
    pkt[0:4] = b"WACA"
    struct.pack_into("<H", pkt, 0x04, 0)
    struct.pack_into("<H", pkt, 0x06, 1)
    struct.pack_into("<I", pkt, 0x08, 8)
    pkt[0x0C:0x1C] = kaca[0x0C:0x1C]
    struct.pack_into("<I", pkt, 0x1C, ip2u32(teacher_ip))
    struct.pack_into("<I", pkt, 0x20, channel & 0xFFFFFFFF)
    return bytes(pkt)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hex-file", required=True)
    ap.add_argument("--bind", default="192.168.100.108")
    ap.add_argument("--port", type=int, default=4705)
    ap.add_argument("--target", default="192.168.100.165")
    ap.add_argument("--dport", type=int, default=4705)
    ap.add_argument("--interval", type=float, default=0.5)
    ap.add_argument("--seconds", type=int, default=40)
    ap.add_argument("--channel", type=int, default=1)
    ap.add_argument("--log", default="")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    with open(args.hex_file, "r", encoding="utf-8") as f:
        base = bytearray(bytes.fromhex(f.read().strip()))
    if len(base) != 112 or base[:4] != b"CANC":
        print("hex-file 必须是 112 字节 CANC")
        return 2

    if args.dry_run:
        base[0x0C:0x1C] = bytes(random.getrandbits(8) for _ in range(16))
        base[0x20:0x24] = socket.inet_aton(args.bind)
        print("DRYRUN len=%d hex=%s" % (len(base), bytes(base).hex()))
        return 0

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind((args.bind, args.port))
    except OSError as e:
        print("BIND-FAILED %s:%d %s" % (args.bind, args.port, e))
        return 2
    s.settimeout(0.2)
    print("LISTEN=%s:%d target=%s:%d interval=%.2fs" % (args.bind, args.port, args.target, args.dport, args.interval), flush=True)

    logf = None
    if args.log:
        logf = open(args.log, "a", encoding="utf-8")
        logf.write("Time,Kind,Peer,Len,Guid,Channel,Note\n")
        logf.flush()

    def log(kind, peer, ln, guid, note):
        line = "%s,%s,%s,%d,%s,%d,%s" % (time.strftime("%H:%M:%S") + (".%03d" % (int(time.time() * 1000) % 1000)),
                                         kind, peer, ln, guid, args.channel, note)
        print(line, flush=True)
        if logf:
            logf.write(line + "\n"); logf.flush()

    t0 = time.time()
    last_send = 0.0
    n_canc = n_kaca = n_waca = n_other = 0
    try:
        while time.time() - t0 < args.seconds:
            now = time.time()
            if now - last_send >= args.interval:
                pkt = bytearray(base)
                pkt[0x0C:0x1C] = bytes(random.getrandbits(8) for _ in range(16))
                pkt[0x20:0x24] = socket.inet_aton(args.bind)
                try:
                    s.sendto(bytes(pkt), (args.target, args.dport))
                    n_canc += 1
                except OSError as e:
                    print("SEND-FAIL %s" % e, flush=True)
                last_send = now
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                continue
            peer = "%s:%d" % addr
            if data[:4] == b"KACA" and len(data) >= 32:
                n_kaca += 1
                guid = data[0x0C:0x1C].hex()
                log("RX_KACA", peer, len(data), guid, "match")
                w = build_waca(data, args.bind, args.channel)
                try:
                    s.sendto(w, addr)
                    n_waca += 1
                    log("TX_WACA", peer, len(w), guid, "ok")
                except OSError as e:
                    log("TX_WACA", peer, 0, guid, "fail:%s" % e)
            else:
                n_other += 1
                tag = data[:4].decode("latin1", "replace")
                log("RX_OTHER", peer, len(data), tag, "not-kaca")
    finally:
        s.close()
        if logf:
            logf.close()
    print("SUMMARY CANC=%d KACA=%d WACA=%d OTHER=%d" % (n_canc, n_kaca, n_waca, n_other), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
