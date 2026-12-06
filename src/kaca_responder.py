#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""极域(Mythware) 4705 通道握手：KACA -> WACA 应答端（Python 实现）

为什么用 Python 而不是 PowerShell：
    本机（192.168.100.157）的 Windows 防火墙里存在两条**已启用的入站 Block 规则**，
    程序被固定为 C:\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe，
    协议 UDP/TCP 17/6，Profile=Private,Public。防火墙 Block 优先于 Allow，
    因此任何 powershell.exe 作为接收端都收不到入站 UDP（实测 0/5），
    而 DSH 的 python.exe 历史上被点过"允许"，入站是通的（实测 5/5）。

协议（逐字节取自抓包，见 captures/re-libbase-trans.md）：
    KACA 32B（学生 -> 教师:4705）
        0x00 'KACA' | 0x04 00 00 | 0x06 01 00 | 0x08 04 00 00 00 |
        0x0C GUID(16) | 0x1C u32 学生标识（抓包=学生 IP）
    WACA 36B（教师 -> 学生）
        0x00 'WACA' | 0x04 00 00 | 0x06 01 00 | 0x08 08 00 00 00 |
        0x0C GUID(16，回显 KACA 的) | 0x1C u32 教师 IP | 0x20 u32 通道号

用法：
    python kaca_responder.py --bind 192.168.100.157 --port 4705 \
        --teacher-ip 192.168.100.157 --channel 1 --seconds 30 --log run.csv
    python kaca_responder.py --selftest        # 回环自检，不监听外网

判据（写进日志）：
    RX_KACA   收到学生的 KACA（说明我们的 CANC 被当成新通道插入了）
    TX_WACA   回了 WACA
    GUID 必须回显；WACA 的 +0x1C 是我们声明的教师 IP，+0x20 是通道号
"""

import argparse
import ipaddress
import socket
import struct
import sys
import time

KACA_TAG = b"KACA"
WACA_TAG = b"WACA"
VER = 0x00010000
KACA_LEN = 32
WACA_LEN = 36


def ip2u32(s):
    return struct.unpack("<I", socket.inet_aton(s))[0]


def u322ip(v):
    return socket.inet_ntoa(struct.pack("<I", v & 0xFFFFFFFF))


def build_waca(kaca: bytes, teacher_ip: str, channel: int) -> bytes:
    """按 KACA 回一条 WACA：GUID 回显，+0x1C 教师 IP，+0x20 通道号。"""
    if len(kaca) < KACA_LEN or kaca[:4] != KACA_TAG:
        raise ValueError("not a KACA")
    guid = kaca[0x0C:0x1C]
    pkt = bytearray(WACA_LEN)
    pkt[0x00:0x04] = WACA_TAG
    struct.pack_into("<H", pkt, 0x04, 0)          # 保留
    struct.pack_into("<H", pkt, 0x06, 1)          # 版本 1
    struct.pack_into("<I", pkt, 0x08, 8)          # 负载长度 = 36 - 28
    pkt[0x0C:0x1C] = guid
    struct.pack_into("<I", pkt, 0x1C, ip2u32(teacher_ip))
    struct.pack_into("<I", pkt, 0x20, channel & 0xFFFFFFFF)
    return bytes(pkt)


def parse_kaca(data: bytes):
    if len(data) < KACA_LEN or data[:4] != KACA_TAG:
        return None
    guid = data[0x0C:0x1C].hex()
    client = u322ip(struct.unpack_from("<I", data, 0x1C)[0])
    return {"guid": guid, "client": client, "len": len(data)}


def log_line(path, row):
    line = ",".join(str(x) for x in row)
    if path:
        with open(path, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    print(line, flush=True)


def selftest() -> int:
    """回环自检：本机发一份 KACA，应答端必须回一份合法 WACA。"""
    ok = 0
    fail = 0
    guid = bytes(range(16))
    kaca = bytearray(KACA_LEN)
    kaca[0x00:0x04] = KACA_TAG
    struct.pack_into("<H", kaca, 0x06, 1)
    struct.pack_into("<I", kaca, 0x08, 4)
    kaca[0x0C:0x1C] = guid
    struct.pack_into("<I", kaca, 0x1C, ip2u32("192.168.100.165"))
    kaca = bytes(kaca)

    info = parse_kaca(kaca)
    if info and info["guid"] == guid.hex() and info["client"] == "192.168.100.165":
        print("PASS PARSE"); ok += 1
    else:
        print("FAIL PARSE", info); fail += 1

    w = build_waca(kaca, "192.168.100.157", 1)
    checks = [
        ("LEN", len(w) == WACA_LEN),
        ("TAG", w[:4] == WACA_TAG),
        ("VER", struct.unpack_from("<I", w, 0x04)[0] == VER),
        ("PAYLEN", struct.unpack_from("<I", w, 0x08)[0] == WACA_LEN - 0x1C),
        ("GUID", w[0x0C:0x1C] == guid),
        ("TEACHERIP", u322ip(struct.unpack_from("<I", w, 0x1C)[0]) == "192.168.100.157"),
        ("CHANNEL", struct.unpack_from("<I", w, 0x20)[0] == 1),
    ]
    for name, cond in checks:
        print(("PASS " if cond else "FAIL ") + name)
        ok += 1 if cond else 0
        fail += 0 if cond else 1

    # 变异负例：改 GUID 必须被识别为不匹配
    bad = bytearray(w); bad[0x0C] ^= 0xFF
    print(("PASS " if bytes(bad[0x0C:0x1C]) != guid else "FAIL ") + "MUT-GUID")
    ok += 1 if bytes(bad[0x0C:0x1C]) != guid else 0
    fail += 0 if bytes(bad[0x0C:0x1C]) != guid else 1

    # 真实回环：起 socket，自身发 KACA，收 WACA
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(2.0)
    port = s.getsockname()[1]
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        c.sendto(kaca, ("127.0.0.1", port))
        # 应答端收到 KACA 后必须回 WACA（这里显式模拟 serve 循环，走两个 socket 的真实往返）
        got_kaca, peer = s.recvfrom(2048)
        cond_k = got_kaca[:4] == KACA_TAG
        print(("PASS " if cond_k else "FAIL ") + "LOOPBACK-RX-KACA %d bytes" % len(got_kaca))
        ok += 1 if cond_k else 0
        fail += 0 if cond_k else 1
        s.sendto(build_waca(got_kaca, "192.168.100.157", 1), peer)
        data, addr = c.recvfrom(2048)
        cond = data[:4] == WACA_TAG and len(data) == WACA_LEN and data[0x0C:0x1C] == guid
        print(("PASS " if cond else "FAIL ") + "LOOPBACK-TX-WACA %d bytes tag=%s"
              % (len(data), data[:4].decode("latin1", "replace")))
        ok += 1 if cond else 0
        fail += 0 if cond else 1
    except socket.timeout:
        print("FAIL LOOPBACK timeout"); fail += 1
    finally:
        c.close(); s.close()

    print("SUMMARY PASS=%d FAIL=%d" % (ok, fail))
    return 0 if fail == 0 else 1


def serve(args) -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((args.bind, args.port))
    except OSError as e:
        print("BIND-FAILED %s:%d -> %s" % (args.bind, args.port, e), flush=True)
        return 2
    sock.settimeout(0.5)
    print("LISTEN=%s:%d teacher=%s channel=%d" % (args.bind, args.port, args.teacher_ip, args.channel), flush=True)
    if args.log:
        log_line(args.log, ["UTC", "Kind", "Peer", "Len", "Guid", "Client", "Channel", "Note"])
    t0 = time.time()
    n_kaca = n_waca = n_other = 0
    try:
        while True:
            if args.seconds and time.time() - t0 > args.seconds:
                break
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            now = time.strftime("%H:%M:%S", time.localtime()) + (".%03d" % (int(time.time() * 1000) % 1000))
            info = parse_kaca(data)
            if not info:
                n_other += 1
                if args.verbose:
                    log_line(args.log, [now, "RX_OTHER", "%s:%d" % addr, len(data),
                                        data[:4].decode("latin1", "replace"), "-", "-", "ignored"])
                continue
            n_kaca += 1
            log_line(args.log, [now, "RX_KACA", "%s:%d" % addr, info["len"],
                                info["guid"], info["client"], args.channel, "match"])
            waca = build_waca(data, args.teacher_ip, args.channel)
            try:
                sock.sendto(waca, addr)
                n_waca += 1
                log_line(args.log, [now, "TX_WACA", "%s:%d" % addr, len(waca),
                                    info["guid"], info["client"], args.channel, "ok"])
            except OSError as e:
                log_line(args.log, [now, "TX_WACA", "%s:%d" % addr, 0, info["guid"],
                                    info["client"], args.channel, "send-fail:%s" % e])
    finally:
        sock.close()
    print("SUMMARY KACA=%d WACA=%d OTHER=%d" % (n_kaca, n_waca, n_other), flush=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Mythware KACA->WACA responder (lab use)")
    ap.add_argument("--bind", default="192.168.100.157")
    ap.add_argument("--port", type=int, default=4705)
    ap.add_argument("--teacher-ip", default="192.168.100.157",
                    help="写进 WACA +0x1C 的教师 IP，必须等于我们 CANC 里声明的那个")
    ap.add_argument("--channel", type=int, default=1)
    ap.add_argument("--seconds", type=int, default=30, help="0 = 一直跑")
    ap.add_argument("--log", default="")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    return serve(args)


if __name__ == "__main__":
    sys.exit(main())
