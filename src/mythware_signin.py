#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mythware_signin.py —— 极域(Mythware) 学生端「签到请求」发送器

协议来源：2026-12-05 在真实教室环境（教师机 192.168.100.108 / 学生机 192.168.100.165、.198，
极域 2.07.0.13488）抓到的实际签到流量，逐字节还原。不是猜的。

用法
----
  1) 只查学号（不发姓名）：
        python mythware_signin.py probe  --teacher 192.168.100.108 --sid 2025001
  2) 签 到（学号 + 姓名，访客/名单外学生走这条）：
        python mythware_signin.py signin --teacher 192.168.100.108 --sid 2025001 --name TESTUSER
  3) 循环等待教师发起签到后自动签到：
        python mythware_signin.py watch  --teacher 192.168.100.108 --sid 2025001 --name TESTUSER

依赖：仅标准库。

协议速查（DMOC / UDP 4705）
---------------------------
  +0x00  "DMOC"                       magic
  +0x04  00 00 01 00                  version
  +0x08  u32 = total - 0x1C           长度1
  +0x0C  16B GUID                     每个事务随机
  +0x1C  u32 = 0x00004E20  (20000)    固定
  +0x20  4B  本机 IP
  +0x24  u32 = total - 0x29           长度2
  +0x28  u32 = 同 +0x24
  +0x2C  u32 = 0x00000200             消息类：命令事务
  +0x30  u32 = 0                     保留
  +0x34  u32 = 0x0000001B (27)        命令字：Name / 身份事务
  +0x38  u32 = 子命令
              4 = 查学号        payload = IP(4) + 学号[128] + tail[10]
              5 = 查无此人回复   (教师 -> 学生)
              6 = 提交学号+姓名  payload = IP(4) + 学号[128] + 姓名[256] + tail[2]
              7 = 签到会话参数   (教师 -> 学生)  body = u32 0x50, u32 0x3C
  0x3C   变长 payload
  学号字段 128 字节、姓名字段 256 字节，均为 UTF-16LE、NUL 结尾、余下补 0。

  tail 是原程序固定缓冲区的尾巴，实测成功签到为 00 70（查学号是 9×00 + 22）。
  这里原样保留，不做语义假设。

回执：教师回 TRMC（32 字节：magic + ver + u32 4 + GUID + 教师 IP），GUID 与本包一致。
"""

import argparse
import os
import socket
import struct
import sys
import time
import uuid

MAGIC = b"DMOC"
VERSION = 0x00010000
CONST_4E20 = 0x00004E20
CLASS_COMMAND = 0x00000200
CMD_NAME = 0x0000001B

SUB_PROBE = 4    # 查学号
SUB_REPLY = 5    # 教师回：学号不存在
SUB_SIGNIN = 6   # 提交学号 + 姓名
SUB_SESSION = 7  # 教师下发签到会话参数

SID_FIELD = 128  # 学号字段长度（字节）
NAME_FIELD = 256  # 姓名字段长度（字节）

PORT = 4705


# --------------------------------------------------------------------------
# 报文构造
# --------------------------------------------------------------------------
def _utf16_fixed(text, field_len):
    """UTF-16LE 编码后放进定长字段：NUL 结尾，余下补 0。超长截断。"""
    raw = text.encode("utf-16-le")
    max_chars = (field_len // 2) - 1
    if len(raw) // 2 > max_chars:
        raw = raw[: max_chars * 2]
    return raw + b"\x00" * (field_len - len(raw))


def build_name_packet(local_ip, sub, sid, name=None, guid=None, tail=None):
    """构造 DMOC/Name 事务包。

    local_ip  4 字节 或点分字符串，作为 +0x20 及 payload 首字段
    sub       4=查学号, 6=提交学号+姓名
    sid       学号字符串
    name      姓名（sub=6 必填）
    guid      16 字节；None 则随机
    tail      尾部附加字节；None 用实测默认值
    """
    if isinstance(local_ip, str):
        local_ip = socket.inet_aton(local_ip)
    if len(local_ip) != 4:
        raise ValueError("local_ip 必须是 4 字节或点分 IPv4")

    if guid is None:
        guid = uuid.uuid4().bytes
    if len(guid) != 16:
        raise ValueError("guid 必须 16 字节")

    body = bytearray()
    if sub == SUB_PROBE:
        # 查学号 sub=4：实测 202 字节报文
        #   payload = u32(0) + IP(4) + u32(1) + 学号[128] + tail[2]
        # 首个 u32 与 u32(1) 的语义未定（静态无对应符号），此处按实测字节复现。
        body += struct.pack("<I", 0)
        body += local_ip
        body += struct.pack("<I", 1)
        body += _utf16_fixed(sid, SID_FIELD)
        default_tail = b"\x00\x22"
    elif sub == SUB_SIGNIN:
        # 提交学号+姓名 sub=6：实测 450 字节报文
        #   payload = IP(4) + 学号[128] + 姓名[256] + tail[2]
        body += local_ip
        body += _utf16_fixed(sid, SID_FIELD)
        body += _utf16_fixed(name or "", NAME_FIELD)
        default_tail = b"\x00\x70"
    else:
        raise ValueError(f"未实测过的子命令 0x{sub:x}，拒绝凭猜测构造")
    body += default_tail if tail is None else tail

    total = 0x3C + len(body)
    hdr = bytearray()
    hdr += MAGIC
    hdr += struct.pack("<I", VERSION)
    hdr += struct.pack("<I", total - 0x1C)
    hdr += guid
    hdr += struct.pack("<I", CONST_4E20)
    hdr += local_ip
    hdr += struct.pack("<I", total - 0x29)
    hdr += struct.pack("<I", total - 0x29)
    hdr += struct.pack("<I", CLASS_COMMAND)
    hdr += struct.pack("<I", 0)
    hdr += struct.pack("<I", CMD_NAME)
    hdr += struct.pack("<I", sub)
    assert len(hdr) == 0x3C, len(hdr)
    return bytes(hdr) + bytes(body), guid


def build_trmc_ack(guid, local_ip):
    """回执确认：TRMC + ver + u32(4) + GUID + 本机 IP（32 字节）。"""
    if isinstance(local_ip, str):
        local_ip = socket.inet_aton(local_ip)
    return b"TRMC" + struct.pack("<I", VERSION) + struct.pack("<I", 4) + guid + local_ip


# --------------------------------------------------------------------------
# 解析
# --------------------------------------------------------------------------
def parse_packet(data):
    """返回 dict 或 None。"""
    if len(data) < 0x3C or data[:4] != MAGIC:
        return None
    return {
        "len": len(data),
        "guid": data[0x0C:0x1C],
        "src_ip": ".".join(str(b) for b in data[0x20:0x24]),
        "cls": struct.unpack_from("<I", data, 0x2C)[0],
        "cmd": struct.unpack_from("<I", data, 0x34)[0],
        "sub": struct.unpack_from("<I", data, 0x38)[0],
        "body": data[0x3C:],
    }


def _decode_utf16_field(body, offset, field_len):
    raw = body[offset:offset + field_len]
    end = raw.find(b"\x00\x00")
    if end == -1:
        end = len(raw)
    if end % 2:
        end -= 1
    try:
        return raw[:end].decode("utf-16-le")
    except Exception:
        return ""


def local_ip_towards(teacher_ip):
    """取到教师机方向的本机出口 IP。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((teacher_ip, PORT))
        return s.getsockname()[0]
    finally:
        s.close()


# --------------------------------------------------------------------------
# 收发
# --------------------------------------------------------------------------
class Signer:
    def __init__(self, teacher_ip, local_ip=None, timeout=3.0, verbose=True):
        self.teacher_ip = teacher_ip
        self.local_ip = local_ip or local_ip_towards(teacher_ip)
        self.timeout = timeout
        self.verbose = verbose
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("0.0.0.0", 0))
        self.sock.settimeout(timeout)
        self.local_port = self.sock.getsockname()[1]

    def log(self, msg):
        if self.verbose:
            print(msg, flush=True)

    def _send(self, pkt):
        self.sock.sendto(pkt, (self.teacher_ip, PORT))

    def _wait_ack(self, guid):
        """等教师对同一 GUID 的 TRMC 回执。"""
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                return None
            if data[:4] == b"TRMC" and len(data) >= 0x1C and data[0x0C:0x1C] == guid:
                return addr
            # 顺带把教师发来的 DMOC 也认下来
            info = parse_packet(data)
            if info and info["cmd"] == CMD_NAME:
                self.log(f"    <- 教师 DMOC sub={info['sub']} len={info['len']}")
                if info["sub"] == SUB_REPLY:
                    return ("reply", info)
        return None

    def probe(self, sid):
        """查学号：sub=4。返回 (acked, teacher_reply_sub)。"""
        pkt, guid = build_name_packet(self.local_ip, SUB_PROBE, sid)
        self.log(f"[probe] {self.local_ip}:{self.local_port} -> {self.teacher_ip}:{PORT}"
                 f"  sid={sid!r}  {len(pkt)}B  guid={guid.hex()}")
        self._send(pkt)
        res = self._wait_ack(guid)
        if res is None:
            self.log("  [!] 无回执")
            return False, None
        if isinstance(res, tuple) and res[0] == "reply":
            return True, res[1]["sub"]
        self.log(f"  [+] TRMC 回执 from {res[0]}")
        return True, None

    def signin(self, sid, name):
        """提交学号+姓名：sub=6。"""
        pkt, guid = build_name_packet(self.local_ip, SUB_SIGNIN, sid, name)
        self.log(f"[signin] {self.local_ip}:{self.local_port} -> {self.teacher_ip}:{PORT}"
                 f"  sid={sid!r} name={name!r}  {len(pkt)}B  guid={guid.hex()}")
        self._send(pkt)
        res = self._wait_ack(guid)
        if res is None:
            self.log("  [!] 无回执")
            return False
        self.log(f"  [+] 教师已确认 (TRMC)")
        return True

    def ack(self, guid):
        self._send(build_trmc_ack(guid, self.local_ip))

    def close(self):
        self.sock.close()


# --------------------------------------------------------------------------
# 命令
# --------------------------------------------------------------------------
def cmd_probe(args):
    s = Signer(args.teacher, args.local_ip, args.timeout, not args.quiet)
    try:
        ok, sub = s.probe(args.sid)
        if not ok:
            print("结果：无回应（教师未在签到 / 网络不通 / 端口被挡）")
            return 2
        if sub == SUB_REPLY:
            print("结果：学号不在名单中 —— 需要用 signin 模式补充姓名（访客签到）")
        else:
            print("结果：教师已收到查学号请求")
        return 0
    finally:
        s.close()


def cmd_signin(args):
    s = Signer(args.teacher, args.local_ip, args.timeout, not args.quiet)
    try:
        ok = s.signin(args.sid, args.name)
        print("结果：签到请求已送达" if ok else "结果：发送成功但未收到教师确认")
        return 0 if ok else 3
    finally:
        s.close()


def cmd_watch(args):
    """监听教师下发（sub=7 会话参数 / sub=5 提示），出现即签到。"""
    s = Signer(args.teacher, args.local_ip, 1.0, not args.quiet)
    print(f"[watch] 监听 {s.local_ip} 上的教师下发，最长 {args.duration}s")
    print(f"[watch] 一旦发现教师发起签到，自动以 {args.sid!r}/{args.name!r} 签到")
    deadline = time.time() + args.duration
    done = False
    try:
        while time.time() < deadline and not done:
            try:
                data, addr = s.sock.recvfrom(65535)
            except socket.timeout:
                continue
            info = parse_packet(data)
            if not info or info["cmd"] != CMD_NAME:
                continue
            print(f"  <- sub={info['sub']} len={info['len']} from {addr[0]}")
            if info["sub"] == SUB_SESSION:
                body = info["body"]
                if len(body) >= 8:
                    late = struct.unpack_from("<I", body, 0)[0]
                    total = struct.unpack_from("<I", body, 4)[0]
                    print(f"     会话参数: 0x{late:02x}={late}  0x{total:02x}={total}")
                done = s.signin(args.sid, args.name) or done
    finally:
        s.close()
    if not done:
        print("结果：监听期内教师未发起签到")
        return 4
    return 0


def cmd_selftest(args):
    """用抓包原文校验构造函数逐字节正确。"""
    cases = [
        ("signin(sub=6)", args.fixture_signin, SUB_SIGNIN, "2025001", "TESTUSER"),
        ("probe (sub=4)", args.fixture_probe, SUB_PROBE, "2025001", None),
    ]
    fail = 0
    for label, path, sub, sid, name in cases:
        if not path:
            print(f"[selftest] SKIP {label}: 未提供样本")
            continue
        real = bytes.fromhex(open(path, "r", encoding="utf-8").read().strip())
        built, _ = build_name_packet(
            real[0x20:0x24], sub, sid, name, guid=real[0x0C:0x1C]
        )
        if built == real:
            print(f"[selftest] OK   {label}  逐字节一致 ({len(real)} 字节)")
        else:
            fail += 1
            print(f"[selftest] FAIL {label}  built={len(built)}B real={len(real)}B")
            for i, (a, b) in enumerate(zip(built, real)):
                if a != b:
                    print(f"   首个差异 @0x{i:03x}: built={a:02x} real={b:02x}")
                    break
    if args.fixture_session:
        sess = bytes.fromhex(open(args.fixture_session, "r", encoding="utf-8").read().strip())
        info = parse_packet(sess)
        if info and info["sub"] == SUB_SESSION and len(info["body"]) >= 8:
            a, b = struct.unpack_from("<II", info["body"], 0)
            print(f"[selftest] OK   session(sub=7) 解析: 0x{a:02x}={a} 0x{b:02x}={b} ({len(sess)} 字节)")
        else:
            fail += 1
            print("[selftest] FAIL session(sub=7) 解析")
    return 0 if fail == 0 else 1


def main():
    ap = argparse.ArgumentParser(
        description="极域学生端签到请求发送器（协议还原自 2.07.0.13488 实测流量）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--teacher", required=True, help="教师机 IP")
        p.add_argument("--local-ip", default=None, help="本机出口 IP（默认自动探测）")
        p.add_argument("--timeout", type=float, default=3.0, help="等待回执秒数")
        p.add_argument("--quiet", action="store_true")

    p1 = sub.add_parser("probe", help="只查学号（sub=4）")
    common(p1)
    p1.add_argument("--sid", required=True, help="学号")
    p1.set_defaults(func=cmd_probe)

    p2 = sub.add_parser("signin", help="提交学号+姓名签到（sub=6）")
    common(p2)
    p2.add_argument("--sid", required=True, help="学号")
    p2.add_argument("--name", required=True, help="姓名")
    p2.set_defaults(func=cmd_signin)

    p3 = sub.add_parser("watch", help="等教师发起签到后自动签到")
    common(p3)
    p3.add_argument("--sid", required=True)
    p3.add_argument("--name", required=True)
    p3.add_argument("--duration", type=float, default=600.0)
    p3.set_defaults(func=cmd_watch)

    p4 = sub.add_parser("selftest", help="用抓包原文校验报文构造")
    p4.add_argument("--fixture-signin", default=None, help="sub=6 真实报文 hex 文件")
    p4.add_argument("--fixture-probe", default=None, help="sub=4 真实报文 hex 文件")
    p4.add_argument("--fixture-session", default=None, help="sub=7 真实报文 hex 文件")
    p4.set_defaults(func=cmd_selftest)

    args = ap.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
