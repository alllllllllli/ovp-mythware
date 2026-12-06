# -*- coding: utf-8 -*-
"""Generate src/dmoc_packets.psd1 (UTF-8 with BOM) from the extracted bytes.

Never hand-transcribes a byte: every Hex string comes straight out of
captures/dmoc/extracted/*.json.
"""
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EXT = os.path.join(HERE, "extracted")
WS = os.path.abspath(os.path.join(HERE, "..", ".."))
OUT_PSD1 = os.path.join(WS, "src", "dmoc_packets.psd1")

MASK = [(0x0C, 0x1C), (0x20, 0x24)]  # GUID, sender IPv4


def load(tag):
    return json.load(open(os.path.join(EXT, "%s.json" % tag), encoding="utf-8"))


def ranges(x, y, n):
    out, cur = [], None
    for i in range(n):
        if x[i] != y[i]:
            if cur and cur[1] == i - 1:
                cur[1] = i
            else:
                if cur:
                    out.append(tuple(cur))
                cur = [i, i]
    if cur:
        out.append(tuple(cur))
    return out


def masked_ranges(x, y):
    n = min(len(x), len(y))
    out = []
    for i in range(n):
        if any(s <= i < e for s, e in MASK):
            continue
        if x[i] != y[i]:
            out.append(i)
    rr, cur = [], None
    for i in out:
        # merge with 1-byte tolerance: UTF-16 text only differs on the low byte,
        # so raw diffs arrive as every-other-byte singletons.
        if cur and i - cur[1] <= 2:
            cur[1] = i
        else:
            if cur:
                rr.append(tuple(cur))
            cur = [i, i]
    if cur:
        rr.append(tuple(cur))
    return rr


def psq(s):
    return "'" + s.replace("'", "''") + "'"


def psbool(b):
    return "$true" if b else "$false"


def main():
    s1, s2, s3 = load("src1"), load("src2"), load("src3")
    P1 = {p["index"]: bytes.fromhex(p["hex"]) for p in s1["packs"]}
    P2 = {p["index"]: bytes.fromhex(p["hex"]) for p in s2["packs"]}
    G = {p["section"]: bytes.fromhex(p["hex"]) for p in s3["sections"] if p.get("hex")}
    # Hex origin: Msg/Cmd 取源2（完整可复用模板），Reboot/Shutdown 取 gist 抓包原文。
    # 另一来源始终进 CrossCheck 做交叉比对；这个选择是"库基线从哪抄"，不是"谁对"的结论。
    roles = [("Msg", 0, "发送消息", 954, "src2-Jiyu_udp_attack"),
             ("Cmd", 1, "执行命令", 906, "src2-Jiyu_udp_attack"),
             ("Reboot", 2, "重启", 582, "src3-gist"),
             ("Shutdown", 3, "关机", 582, "src3-gist")]

    # ---- known divergences, computed not asserted
    div = {}
    for role, i, sec, ln, origin in roles:
        base = P2[i] if origin == "src2-Jiyu_udp_attack" else G[sec]
        d = []
        for sid in ("src1-JiYuTrainer", "src2-Jiyu_udp_attack", "src3-gist"):
            if sid == origin:
                continue
            other = P1[i] if sid == "src1-JiYuTrainer" else (
                P2[i] if sid == "src2-Jiyu_udp_attack" else G[sec])
            d.append({"Source": sid, "Len": len(other),
                      "Ranges": masked_ranges(base, other)})
        div[role] = d

    print("== computed divergences (Hex vs each other source, GUID+IPv4 masked)")
    for role, d in div.items():
        for e in d:
            print("  %-9s %-22s %s" % (role, e["Source"],
                                       ["0x%03x..0x%03x" % r for r in e["Ranges"]]))

    # ---- string field text decodes (independent check values for the doc)
    def wtext(b, off):
        out = []
        i = off
        while i + 1 < len(b):
            cp = b[i] | (b[i + 1] << 8)
            if cp == 0:
                break
            out.append(chr(cp))
            i += 2
        return "".join(out)

    print("\n== decoded strings")
    for role, i, sec, ln, origin in roles:
        g = G[sec]
        for off in (0x38, 0x3C, 0x44, 0x69, 0x242):
            t = wtext(g, off)
            if t and all(0x20 <= ord(c) for c in t):
                print("  gist %-9s @0x%03x = %r" % (role, off, t))
    for nm, b, off in (("s1.Cmd", P1[1], 0x3C), ("s1.Cmd", P1[1], 0x69),
                       ("s2.Cmd", P2[1], 0x3C), ("s2.Cmd", P2[1], 0x23C)):
        print("  %-7s @0x%03x = %r" % (nm, off, wtext(b, off)))

    # ---- emit psd1
    L = []
    w = L.append
    w("# dmoc_packets.psd1 -- Mythware (jizhi / TopDomain) DMOC UDP packet template library")
    w("# Generated: %s" % "2026-12-06")
    w("# Generator: captures/dmoc/gen_psd1.py  (byte-for-byte from captures/dmoc/extracted/*.json)")
    w("# Read-only artefact: this file describes bytes, it does not send any.")
    w("@{" )
    w("    Version = '1.0.0'")
    w("    GeneratedAt = '2026-12-06T07:20:00+08:00'")
    w("    Note = %s" % psq(
        "每个包的 Hex 来源见该包的 HexOrigin：Msg/Cmd 抄源2（完整可复用模板），"
        "Reboot/Shutdown 抄源3 gist 抓包原文。另一来源的完整字节在 CrossCheck 里，供逐字节比对。"
        "本库只描述字节，不含任何发送逻辑。"))
    w("    Envelope = @{")
    w("        Note = '所有 DMOC 事务共用的定长信封；Msg/Cmd/Reboot/Shutdown 与签到帧(0x1B/6, 450B) 同构'")
    w("        HeaderLength = 28")
    w("        PayloadLengthField = 8")
    w("        ResidualBase = 41")
    w("        GuidOffset = 12")
    w("        GuidLength = 16")
    w("        SenderIpOffset = 32")
    w("    }")
    w("")
    w("    Source = @(")
    w("        @{")
    w("            Id = 'src1-JiYuTrainer'")
    w("            Url = 'https://raw.githubusercontent.com/imengyu/JiYuTrainer/HEAD/JiYuTrainer/JyUdpAttack.h'")
    w("            Path = 'captures\\dmoc\\raw\\src1_JyUdpAttack.h'")
    w("            FetchedAtUtc = '2026-12-05T23:07:10Z'")
    w("            Sha256 = '%s'" % s1["file_sha256"])
    w("            Encoding = 'GBK'")
    w("            What = 'basePack[4][PACK_BUFFER_SIZE=128]：每段只存前 128 字节，其余在 C 里被零初始化。'")
    w("        }")
    w("        @{")
    w("            Id = 'src2-Jiyu_udp_attack'")
    w("            Url = 'https://raw.githubusercontent.com/ht0Ruial/Jiyu_udp_attack/HEAD/Jiyu_udp_attack.py'")
    w("            Path = 'captures\\dmoc\\raw\\src2_Jiyu_udp_attack.py'")
    w("            FetchedAtUtc = '2026-12-05T23:07:10Z'")
    w("            Sha256 = '%s'" % s2["file_sha256"])
    w("            Encoding = 'UTF-8'")
    w("            What = 'store[0..3] 共四段完整模板(954/906/582/582)；写入点 -msg=56(0x38)、-c=578(0x242)。'")
    w("        }")
    w("        @{")
    w("            Id = 'src3-gist'")
    w("            Url = 'https://api.github.com/gists/57bdd9578f105f20009cc6fd2b64f4da'")
    w("            Path = 'captures\\dmoc\\raw\\src3_gist.json'")
    w("            FetchedAtUtc = '2026-12-05T23:07:11Z'")
    w("            Sha256 = '%s'" % s3["file_sha256"])
    w("            Encoding = 'UTF-8'")
    w("            What = '文件 mythware-udp1.md：五段抓包 hexdump（消息/关机/重启/关闭应用程序/设置登录模式/执行命令）。'")
    w("            GistUpdatedAt = '%s'" % s3["gist_updated_at"])
    w("        }")
    w("    )")
    w("")

    # Fields table
    fields = [
        ("0x00", 0, 4, "Tag", "'DMOC'，四段与签到帧全同", "Confirmed"),
        ("0x04", 4, 4, "Version", "小端 0x00010000；四段与签到帧全同", "Confirmed"),
        ("0x08", 8, 4, "PayloadLength", "小端 = 总长 - 28（四段与签到帧实测自洽）", "Confirmed"),
        ("0x0C", 12, 16, "TransactionGuid", "每次发送随机化；三源互不相同（见 CrossCheck）", "Inferred"),
        ("0x1C", 28, 4, "Const4E20", "恒为 0x00004E20(=20000)；四段与签到帧全同。语义未定", "Undetermined"),
        ("0x20", 32, 4, "SenderIPv4", "发送方 IPv4（网络字节序）。gist 标注为“教师机 IP”，但签到帧里等于学生机自身 → 是发送方而非教师", "Inferred"),
        ("0x24", 36, 4, "ResidualLength", "小端 = 总长 - 41；与 0x28 恒等", "Confirmed"),
        ("0x28", 40, 4, "ResidualLength2", "与 0x24 逐字节相同", "Confirmed"),
        ("0x2C", 44, 4, "Flags2C", "0x800(Msg) / 0x200(Cmd,Reboot,Shutdown,CloseApp,signin) / 0x4000(LogonMode)", "Undetermined"),
        ("0x30", 48, 4, "Zero30", "四段与签到帧恒为 0", "Undetermined"),
        ("0x34", 52, 4, "CommandWord", "主命令字。0x10000013=重启 / 0x10000014=关机 / 0x10000002=关闭应用 / 0x0F=执行命令 / 0x05=发消息 / 0x1B=签到", "Inferred"),
        ("0x38", 56, 4, "SubWordOrString", "次命令字；但在 Msg(0x05) 族里 0x38 同时也是消息串起点（gist 为 'msg-content-ex'）", "Undetermined"),
        ("0x3C", 60, 4, "BodyStart", "负载起点。Cmd 族为 exe 路径串；签到帧为发送方自身 IPv4", "Inferred"),
        ("0x44", 68, 4, "DisplayText", "Reboot/Shutdown 的展示文本（UTF-16LE，三源逐字节相同）", "Confirmed"),
    ]
    w("    Fields = @(")
    for offh, off, ln, nm, desc, st in fields:
        w("        @{ OffsetHex = '%s'; Offset = %d; Length = %d; Name = '%s'; Desc = %s; Status = '%s' }"
          % (offh, off, ln, nm, psq(desc), st))
    w("    )")
    w("")
    w("    Unknowns = @(")
    for u in [
        "0x1C 恒为 0x00004E20(=20000)：是端口号、业务号还是版本档位，未定。",
        "0x2C 的标志位（0x200/0x800/0x4000）随哪一维变化，未定；与总长不成比例关系。",
        "0x30 恒为 0 但从未见非零样本，是否永远为 0 未定。",
        "0x38 在 Msg 族同时承担“次命令字”和“字符串起点”，两种解释都能被现有字节容纳，未定。",
        "Cmd 包 0x3C 之后到底是“目录串 + 程序名串”（源1）还是“exe 全路径单串”（源2），未定；见 Packets.Cmd.StringFields.LayoutVariants。",
        "Cmd 包命令行写入点：源2 用 578(0x242)，而源1 的片段只到 128 字节、根本容不下命令行，未定。",
        "Cmd 包尾部 0x37C / 0x388 两个 dword 三源不一致（源2=01000000/0000，gist=00000000/0100 且 0x388 处 dword 被 906 上限截断），未定。",
        "0x04 版本号 0x00010000 是否随极域版本变化（v6.0 2021 豪华版走 4988 端口），未定。",
        "0x24/0x28 = 总长-41 的 41 是哪一段的边界（0x28+1 起算），未定。",
        "四段模板的目标端口（4705 vs 4988）与 0x1C 的关系未定。",
    ]:
        w("        %s" % psq(u))
    w("    )")
    w("")
    w("    Packets = @{")

    def emit_string_fields(role):
        if role == "Msg":
            w("            StringFields = @(")
            w("                @{ Name = 'Message'; OffsetHex = '0x38'; Offset = 56; Length = 898; Encoding = 'UTF-16LE';")
            w("                   Terminator = '00 00'; Status = 'Confirmed';")
            w("                   Evidence = 'gist 0x38 起为 msg-content-ex；源2 写入点 56；源1 该区全 0' }")
            w("            )")
            w("            LayoutVariants = @()")
        elif role == "Cmd":
            w("            StringFields = @(")
            w("                @{ Name = 'ExecutablePath'; OffsetHex = '0x3C'; Offset = 60; Length = 40; Encoding = 'UTF-16LE';")
            w("                   Terminator = '00 00'; Status = 'Undetermined';")
            w("                   Evidence = '源1 = C:\\Windows\\system32\\ (20 wchar, 0x3C-0x63, NUL 在 0x64)；源2 = C:\\Windows\\system32\\cmd.exe 单串(0x3C-0x71)；gist = <WINSYSDIR>\\cmd.exe 单串' }")
            w("                @{ Name = 'ExecutableName'; OffsetHex = '0x69'; Offset = 105; Length = 16; Encoding = 'UTF-16LE';")
            w("                   Terminator = '00 00'; Status = 'Undetermined';")
            w("                   Evidence = '仅源1 有：cmd.exe 的 c 落在奇偏移 0x69（0x64-0x68 五个 0x00）；常被引用为 0x6C，实测不是' }")
            w("                @{ Name = 'CommandLine'; OffsetHex = '0x242'; Offset = 578; Length = 328; Encoding = 'UTF-16LE';")
            w("                   Terminator = '00 00'; Status = 'Undetermined';")
            w("                   Evidence = '仅源2：写入点 index=578(0x242)，紧跟模板预置的 /c （0x23C..0x241 共 6 B = 2f 00 63 00 20 00）；写入即接在 /c 之后，构成 cmd.exe /c <串>' }")
            w("            )")
            w("            LayoutVariants = @(")
            w("                @{ Id = 'A'; Name = 'DirectoryPlusName'; Status = 'Undetermined';")
            w("                   Layout = '目录串 @0x3C（UTF-16LE，以 \\ 结尾，NUL @0x64） + 程序名串 @0x69'")
            w("                   Source = 'src1-JiYuTrainer';")
            w("                   ByteEvidence = '0x3C-0x63 = 43 00 3a 00 5c 00 57 00 ... 33 00 32 00 5c 00；0x64 = 00 00；0x69 = 63 00 6d 00 64 00 2e 00 65 00 78 00 65 00 00 00'")
            w("                   FailureRisk = '程序名起于奇偏移 0x69，按 2 字节对齐读会得到 00 63 = U+6300；且源1 片段只有 128 字节，0x08 却宣称 878，直接照发必然越界/被丢弃'")
            w("                   Verdict = '未定，见 spoof_run2/dmoc/V1.md' }")
            w("                @{ Id = 'B'; Name = 'SinglePathPlusCommandLine'; Status = 'Undetermined';")
            w("                   Layout = 'exe 全路径单串 @0x3C + 预置 /c @0x23C(6 B) + 参数串 @0x242'")
            w("                   Source = 'src2-Jiyu_udp_attack';")
            w("                   ByteEvidence = '0x3C-0x71 = C:\\Windows\\system32\\cmd.exe + 00 00；0x23C = 2f 00 63 00 20 00；写入点 578(0x242)'")
            w("                   FailureRisk = '若目标端把 0x3C 当“目录+程序名”两串解析，整串全路径会被截断；若调用方把带 /c 的整条命令行写进 0x242，会变成 /c /c ... 双层前缀'")
            w("                   Verdict = '未定，见 spoof_run2/dmoc/V1.md' }")
            w("            )")
        else:
            w("            StringFields = @(")
            w("                @{ Name = 'DisplayText'; OffsetHex = '0x44'; Offset = 68; Length = 26; Encoding = 'UTF-16LE';")
            w("                   Terminator = '00 00'; Status = 'Confirmed';")
            w("                   Evidence = '三源在该区逐字节相同（源1 前 128 / 源2 全量 / gist 原文）' }")
            w("            )")
            w("            LayoutVariants = @()")

    for role, i, sec, ln, origin in roles:
        base = P2[i] if origin == "src2-Jiyu_udp_attack" else G[sec]
        w("")
        w("        %s = @{" % role)
        w("            Name = '%s'" % role)
        w("            GistSection = '%s'" % sec)
        w("            TotalLength = %d" % ln)
        w("            HexOrigin = '%s'" % origin)
        w("            Hex = '%s'" % base.hex())
        w("            CrossCheck = @(")
        if origin != "src1-JiYuTrainer":
            w("                @{ Source = 'src1-JiYuTrainer'; Len = %d; Hex = '%s' }"
              % (len(P1[i]), P1[i].hex()))
        if origin != "src2-Jiyu_udp_attack":
            w("                @{ Source = 'src2-Jiyu_udp_attack'; Len = %d; Hex = '%s' }"
              % (len(P2[i]), P2[i].hex()))
        if origin != "src3-gist":
            w("                @{ Source = 'src3-gist'; Len = %d; Hex = '%s' }"
              % (len(G[sec]), G[sec].hex()))
        w("            )")
        w("            KnownDivergences = @(")
        for e in div[role]:
            rr = e["Ranges"]
            if not rr:
                w("                @{ Source = '%s'; Ranges = @(); Cause = 'GUID 与发送方 IPv4 之外逐字节相同' }"
                  % e["Source"])
            else:
                key = (role, e["Source"])
                cause = {
                    ("Msg", "src1-JiYuTrainer"): "源1 该区全 0；源2 同（无差异）",
                    ("Msg", "src3-gist"): "gist 在 0x38 起放了默认消息串 msg-content-ex，源2 该区全 0",
                    ("Cmd", "src1-JiYuTrainer"): "源1 0x3C 之后是目录串+程序名串，源2 是单串全路径",
                    ("Cmd", "src3-gist"): "0x3C 起 gist 是字面量 <WINSYSDIR>\\cmd.exe；0x23C 起 gist 全 0 而源2 预置 /c ；0x37C 源2=01000000 gist=00000000；0x388 gist 的 dword 被 906 上限截断",
                    ("Reboot", "src1-JiYuTrainer"): "",
                    ("Reboot", "src2-Jiyu_udp_attack"): "",
                    ("Shutdown", "src1-JiYuTrainer"): "",
                    ("Shutdown", "src2-Jiyu_udp_attack"): "",
                }.get(key, "")
                rs = " , ".join("@{ Start = %d; End = %d; StartHex = '0x%03x'; EndHex = '0x%03x' }" % (a, b, a, b)
                                for a, b in rr)
                w("                @{ Source = '%s'; Ranges = @( %s ); Cause = %s }"
                  % (e["Source"], rs, psq(cause)))
        w("            )")
        emit_string_fields(role)
        w("        }")
    w("    }")
    w("}")
    text = "\r\n".join(L) + "\r\n"

    os.makedirs(os.path.dirname(OUT_PSD1), exist_ok=True)
    with open(OUT_PSD1, "w", encoding="utf-8-sig", newline="") as f:
        f.write(text)
    print("\nWROTE %s  (%d chars)" % (OUT_PSD1, len(text)))
    with open(os.path.join(EXT, "agreement.json"), "w", encoding="utf-8") as f:
        json.dump(div, f, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
