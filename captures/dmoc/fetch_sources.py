# -*- coding: utf-8 -*-
"""Fetch the three DMOC intelligence sources over the local proxy and store them raw.

No sockets to anything except the HTTP proxy 127.0.0.1:7897.
Every fetched file is written to captures/dmoc/raw/source*/ and hashed.
"""
import hashlib
import json
import os
import sys
import time
import urllib.request

PROXY = "http://127.0.0.1:7897"
HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "raw")
os.makedirs(RAW, exist_ok=True)

SOURCES = [
    ("src1_jyutrainer", "https://raw.githubusercontent.com/imengyu/JiYuTrainer/HEAD/JiYuTrainer/JyUdpAttack.h",
     os.path.join(RAW, "src1_JyUdpAttack.h")),
    ("src2_udp_attack", "https://raw.githubusercontent.com/ht0Ruial/Jiyu_udp_attack/HEAD/Jiyu_udp_attack.py",
     os.path.join(RAW, "src2_Jiyu_udp_attack.py")),
    ("src3_gist", "https://api.github.com/gists/57bdd9578f105f20009cc6fd2b64f4da",
     os.path.join(RAW, "src3_gist.json")),
]

opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({"http": PROXY, "https": PROXY})
)
opener.addheaders = [
    ("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) dmoc-static-extract"),
    ("Accept", "*/*"),
]

meta = []
for tag, url, dest in SOURCES:
    rec = {"tag": tag, "url": url, "path": dest}
    try:
        with opener.open(url, timeout=60) as r:
            body = r.read()
        rec["http_status"] = getattr(r, "status", None)
        rec["bytes"] = len(body)
        rec["sha256"] = hashlib.sha256(body).hexdigest()
        with open(dest, "wb") as f:
            f.write(body)
        rec["ok"] = True
    except Exception as e:  # noqa: BLE001 - record the real failure, do not guess
        rec["ok"] = False
        rec["error"] = "%s: %s" % (type(e).__name__, e)
    rec["fetched_at_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    meta.append(rec)
    print(json.dumps(rec, ensure_ascii=False))

with open(os.path.join(RAW, "_fetch_meta.json"), "w", encoding="utf-8") as f:
    json.dump(meta, f, ensure_ascii=False, indent=2)

bad = [m["tag"] for m in meta if not m.get("ok")]
print("FETCH_FAILED=%s" % (",".join(bad) if bad else "none"))
sys.exit(0)
