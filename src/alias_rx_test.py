#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""本机可控实验：验证「绑次要 IP 别名的 socket 能否收到发往该别名的 UDP」。

背景（2026-12-06 实测遗留问题）：
    在以 192.168.100.108/32 别名冒充教师时，学生确实回了包（pktmon 可见
    ANNO x66 / MESS x36 / DENT x30 全部指向 192.168.100.108:5512 / :4705），
    但我们的 python socket 一个都没收到。为判断这是「绑定别名导致收不到」
    还是「其他原因」，用本机回环做可控复现。

用法：
    python alias_rx_test.py --alias 192.168.100.108 --local 192.168.100.142
"""

import argparse
import socket
import sys


def try_recv(sock, timeout=2.0):
    sock.settimeout(timeout)
    try:
        data, addr = sock.recvfrom(2048)
        return data, addr
    except socket.timeout:
        return None, None
    except OSError as e:
        return None, ("ERR", str(e))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--alias", default="192.168.100.108")
    ap.add_argument("--local", default="192.168.100.142")
    ap.add_argument("--port", type=int, default=5512)
    args = ap.parse_args()

    results = []

    # --- 情形 A：socket 绑别名 IP，从本机另一个地址发过来 ---
    try:
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        rx.bind((args.alias, args.port))
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx.bind((args.local, 0))
        tx.sendto(b"A-payload-via-local", (args.alias, args.port))
        d, a = try_recv(rx)
        results.append(("A bind_alias <- from_local", d is not None, "%s from %s" % (d, a)))
        rx.close(); tx.close()
    except OSError as e:
        results.append(("A bind_alias <- from_local", False, "OSError %s" % e))

    # --- 情形 B：socket 绑 0.0.0.0，从本机另一个地址发 ---
    try:
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        rx.bind(("0.0.0.0", args.port))
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx.bind((args.local, 0))
        tx.sendto(b"B-payload", (args.alias, args.port))
        d, a = try_recv(rx)
        results.append(("B bind_any   <- from_local", d is not None, "%s from %s" % (d, a)))
        rx.close(); tx.close()
    except OSError as e:
        results.append(("B bind_any   <- from_local", False, "OSError %s" % e))

    # --- 情形 C：教师形态（监听绑别名 + 发送用别名上的临时端口），自收自发 ---
    try:
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        rx.bind((args.alias, args.port))
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx.bind((args.alias, 0))            # 关键：源也是别名 IP
        tx.sendto(b"C-payload-ephemeral-src", (args.alias, args.port))
        d, a = try_recv(rx)
        results.append(("C bind_alias <- from_alias_ephemeral", d is not None, "%s from %s" % (d, a)))
        rx.close(); tx.close()
    except OSError as e:
        results.append(("C bind_alias <- from_alias_ephemeral", False, "OSError %s" % e))

    # --- 情形 D：绑别名 IP，连续 3 个突发包 ---
    try:
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        rx.bind((args.alias, args.port))
        tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tx.bind((args.local, 0))
        for i in range(3):
            tx.sendto(("D-%d" % i).encode(), (args.alias, args.port))
        got = 0
        for _ in range(3):
            d, a = try_recv(rx, 1.0)
            if d is not None:
                got += 1
        results.append(("D bind_alias 3x burst", got == 3, "got=%d/3" % got))
        rx.close(); tx.close()
    except OSError as e:
        results.append(("D bind_alias 3x burst", False, "OSError %s" % e))

    ok = sum(1 for _, passed, _ in results if passed)
    for name, passed, detail in results:
        print(("PASS " if passed else "FAIL ") + name + "  " + str(detail))
    print("SUMMARY PASS=%d FAIL=%d" % (ok, len(results) - ok))
    return 0 if ok == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
