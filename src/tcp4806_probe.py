#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TCP 4806 监听探针：验证"学生是否会主动连教师的 4806"。

背景：
    真教师 TeacherMain 会监听 TCP 4806。我们 5 轮 5512/4705 全量重放都失败，
    但从未验证过学生是否会主动连 4806 —— 这是唯一还没测过的"教师可辨识特征"。

用法：
    python tcp4806_probe.py --bind 192.168.100.108 --port 4806 --seconds 120 --log out.csv
    python tcp4806_probe.py --selftest
"""

import argparse
import csv
import socket
import sys
import threading
import time


def selftest() -> int:
    ok = fail = 0
    # 起一个监听 + 自己回连，确认日志能记录到连接
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    got = {}

    def acc():
        srv.settimeout(3)
        try:
            c, a = srv.accept()
            c.settimeout(1)
            try:
                data = c.recv(256)
            except socket.timeout:
                data = b""
            got["n"] = len(data)
            c.close()
        except socket.timeout:
            got["n"] = -1

    t = threading.Thread(target=acc)
    t.start()
    time.sleep(0.2)
    cli = socket.create_connection(("127.0.0.1", port), timeout=2)
    cli.sendall(b"HELLO4806")
    time.sleep(0.3)
    cli.close()
    t.join(4)
    srv.close()
    checks = [("ACCEPT-OK", got.get("n") == 9), ("DATA", got.get("n", -1) >= 0)]
    for name, cond in checks:
        print(("PASS " if cond else "FAIL ") + name)
        ok += 1 if cond else 0
        fail += 0 if cond else 1
    print("SUMMARY PASS=%d FAIL=%d" % (ok, fail))
    return 0 if fail == 0 else 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="192.168.100.108")
    ap.add_argument("--port", type=int, default=4806)
    ap.add_argument("--seconds", type=int, default=120)
    ap.add_argument("--log", default="")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((args.bind, args.port))
    except OSError as e:
        print("BIND-FAILED %s:%d %s" % (args.bind, args.port, e), flush=True)
        return 2
    srv.listen(16)
    srv.settimeout(0.5)
    print("LISTEN-TCP=%s:%d" % (args.bind, args.port), flush=True)

    fh = None
    w = None
    if args.log:
        fh = open(args.log, "a", newline="", encoding="utf-8")
        w = csv.writer(fh)
        w.writerow(["Time", "Peer", "Len", "Hex", "Ascii"])

    n = 0
    t0 = time.time()
    while time.time() - t0 < args.seconds:
        try:
            c, addr = srv.accept()
        except socket.timeout:
            continue
        n += 1
        peer = "%s:%d" % addr
        c.settimeout(2.0)
        chunks = []
        try:
            while True:
                b = c.recv(4096)
                if not b:
                    break
                chunks.append(b)
                if sum(len(x) for x in chunks) > 8192:
                    break
        except socket.timeout:
            pass
        except OSError:
            pass
        data = b"".join(chunks)
        hexs = data[:256].hex()
        try:
            asciis = "".join(chr(x) if 32 <= x < 127 else "." for x in data[:128])
        except Exception:
            asciis = ""
        line = "%s,%s,%d,%s,%s" % (time.strftime("%H:%M:%S"), peer, len(data), hexs, asciis)
        print("RX_TCP " + line, flush=True)
        if w:
            w.writerow([time.strftime("%H:%M:%S"), peer, len(data), hexs, asciis])
            fh.flush()
        try:
            c.close()
        except OSError:
            pass
    srv.close()
    if fh:
        fh.close()
    print("SUMMARY CONNECTIONS=%d" % n, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())