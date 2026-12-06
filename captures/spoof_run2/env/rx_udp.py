#!/usr/bin/env python3
"""UDP receiver probe for the inbound-firewall root-cause experiment.

Binds a UDP socket, optionally joins a multicast group, and records every
datagram that reaches the socket as one JSON object per line. ASCII-only
output so no code-page surprises on a cp936 console.
"""
import argparse
import json
import os
import socket
import struct
import sys
import time

MAGIC = b"MYTHWARE-ENV-PROBE-"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--seconds", type=float, default=8.0)
    ap.add_argument("--out", required=True)
    ap.add_argument("--ready", default="")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--multicast", default="")
    ap.add_argument("--ifip", default="")
    ap.add_argument("--label", default="python")
    ap.add_argument("--reuse", action="store_true",
                    help="allow sharing the port (hides conflicts); default is an exclusive bind")
    args = ap.parse_args()

    tag = {"kind": "rx-start", "label": args.label, "pid": os.getpid(),
           "program": sys.executable, "port": args.port,
           "t": round(time.time(), 6),
           "iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()) + f".{int(time.time()*1000)%1000:03d}"}

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if args.reuse:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    else:
        # Exclusive bind: if another process already holds the port, fail loudly
        # instead of silently sharing it and losing datagrams.
        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    except OSError:
        pass
    s.bind((args.bind, args.port))

    joined = False
    if args.multicast:
        if args.ifip:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         socket.inet_aton(args.multicast) + socket.inet_aton(args.ifip))
        else:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                         socket.inet_aton(args.multicast) + socket.inet_aton("0.0.0.0"))
        joined = True

    tag["bound"] = s.getsockname()
    tag["joined"] = joined
    tag["rcvbuf"] = s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)

    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(tag) + "\n")
        fh.flush()
        if args.ready:
            with open(args.ready, "w", encoding="utf-8") as rf:
                rf.write(json.dumps({"ready": True, "bound": s.getsockname(),
                                     "pid": os.getpid(), "t": round(time.time(), 6)}))
        s.settimeout(0.4)
        deadline = time.time() + args.seconds
        n = 0
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                fh.write(json.dumps({"kind": "error", "err": str(exc)}) + "\n")
                break
            n += 1
            fh.write(json.dumps({
                "kind": "rx", "n": n, "t": round(time.time(), 6),
                "iso": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()) + f".{int(time.time()*1000)%1000:03d}",
                "src": f"{addr[0]}:{addr[1]}", "len": len(data),
                "hex": data.hex(), "magic_ok": data.startswith(MAGIC),
            }) + "\n")
            fh.flush()
        fh.write(json.dumps({"kind": "rx-end", "label": args.label, "count": n,
                             "t": round(time.time(), 6)}) + "\n")
        fh.flush()
    s.close()
    sys.stdout.write(f"RX label={args.label} count={n}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
