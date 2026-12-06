#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Minimal pcapng reader for the pktmon capture: lists interfaces, decodes every
EPB, and filters UDP/4705 DMOC frames. Prints arrival timestamps in the guest's
own clock, the frame's DMOC envelope and the UTF-16LE payload string.

No third-party deps on purpose.
"""
import struct
import sys
from pathlib import Path


def read_blocks(data):
    off = 0
    while off + 8 <= len(data):
        btype, blen = struct.unpack_from("<II", data, off)
        if blen < 12 or off + blen > len(data):
            break
        body = data[off + 8: off + blen - 4]
        yield btype, body
        off += blen


def parse(path):
    data = Path(path).read_bytes()
    idbs = []
    eps = []
    for btype, body in read_blocks(data):
        if btype == 0x00000001:  # IDB
            linktype, _res, snaplen = struct.unpack_from("<HHI", body, 0)
            tsresol = 6
            name = None
            o = 8
            while o + 4 <= len(body):
                code, ln = struct.unpack_from("<HH", body, o)
                o += 4
                val = body[o:o + ln]
                o += ln + ((4 - ln % 4) % 4)
                if code == 0:
                    break
                if code == 9 and ln >= 1:      # if_tsresol
                    tsresol = val[0] & 0x7F
                elif code == 2:                 # if_name
                    name = val.decode("utf-8", "replace").rstrip("\x00")
            idbs.append({"linktype": linktype, "tsresol": tsresol, "name": name})
        elif btype == 0x00000006:  # EPB
            iface, tsh, tsl, caplen, origlen = struct.unpack_from("<IIIII", body, 0)
            pkt = body[20:20 + caplen]
            eps.append({"iface": iface, "tsh": tsh, "tsl": tsl,
                        "cap": caplen, "orig": origlen, "data": pkt})
    return idbs, eps


def ts_seconds(idbs, ep):
    res = idbs[ep["iface"]]["tsresol"] if ep["iface"] < len(idbs) else 6
    raw = (ep["tsh"] << 32) | ep["tsl"]
    return raw / float(10 ** res), res


def udp_ipv4(pkt):
    # pktmon linktype is usually Ethernet (1). Walk VLAN tags if present.
    if len(pkt) < 14:
        return None
    o = 12
    etype = struct.unpack_from(">H", pkt, o)[0]
    o += 2
    while etype == 0x8100 and o + 4 <= len(pkt):
        etype = struct.unpack_from(">H", pkt, o + 2)[0]
        o += 4
    if etype != 0x0800:
        return None
    ip = o
    if len(pkt) < ip + 20:
        return None
    ihl = (pkt[ip] & 0x0F) * 4
    proto = pkt[ip + 9]
    src = ".".join(str(b) for b in pkt[ip + 12:ip + 16])
    dst = ".".join(str(b) for b in pkt[ip + 16:ip + 20])
    if proto != 17:
        return None
    u = ip + ihl
    if len(pkt) < u + 8:
        return None
    sport, dport, ulen = struct.unpack_from(">HHH", pkt, u)
    payload = pkt[u + 8: u + ulen]
    return {"src": src, "dst": dst, "sport": sport, "dport": dport, "payload": payload}


def utf16_strings(b):
    out = []
    i = 0
    while i + 1 < len(b):
        chars = []
        j = i
        while j + 1 < len(b) and b[j + 1] == 0 and 32 <= b[j] < 127:
            chars.append(chr(b[j]))
            j += 2
        if len(chars) >= 4:
            out.append((i, "".join(chars)))
            i = j
        else:
            i += 2
    return out


def main(path):
    idbs, eps = parse(path)
    print("interfaces:", len(idbs))
    for i, d in enumerate(idbs):
        print("  [%d] linktype=%d tsresol=%d name=%r" % (i, d["linktype"], d["tsresol"], d["name"]))
    print("packets:", len(eps))
    if not eps:
        return 1
    first, _ = ts_seconds(idbs, eps[0])
    import datetime
    tz = datetime.timezone(datetime.timedelta(hours=8))
    print("capture window start (guest clock):",
          datetime.datetime.fromtimestamp(first, tz).isoformat())

    hits = []
    for ep in eps:
        u = udp_ipv4(ep["data"])
        if not u:
            continue
        p = u["payload"]
        if not p.startswith(b"DMOC"):
            continue
        ts, res = ts_seconds(idbs, ep)
        dt = datetime.datetime.fromtimestamp(ts, tz)
        hits.append((dt, ep, u))
    print("\nDMOC frames:", len(hits))
    seen = set()
    for dt, ep, u in hits:
        key = (u["src"], u["dst"], u["sport"], u["dport"], bytes(u["payload"]))
        dup = key in seen
        seen.add(key)
        p = u["payload"]
        iface = idbs[ep["iface"]]["name"] if ep["iface"] < len(idbs) else "?"
        guid = p[12:28].hex() if len(p) >= 28 else ""
        cmd_id = struct.unpack_from("<I", p, 52)[0] if len(p) >= 56 else -1
        print("%s  if=%s  %s:%d -> %s:%d  len=%d  cap=%d  guid=%s  cmd=0x%x%s" % (
            dt.isoformat(), iface, u["src"], u["sport"], u["dst"], u["dport"],
            len(p), ep["cap"], guid, cmd_id, "  [DUP]" if dup else ""))
        if not dup:
            for off, s in utf16_strings(p):
                print("      str@0x%03X %r" % (off, s))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
