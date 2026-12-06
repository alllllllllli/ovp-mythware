# -*- coding: utf-8 -*-
"""Fetch a file from a Windows box over SSH using powershell -EncodedCommand + base64 stdout."""
import base64, hashlib, os, subprocess, sys, tempfile

PY = r"C:\Users\admin\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
KEY = r"C:\Users\admin\.ssh\id_ed25519_mcloud"
HOST = "admin@192.168.100.165"
OUTDIR = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\bin"

def fetch(name, outname=None, host=HOST, key=KEY):
    ps = (
        "$ErrorActionPreference='Stop';"
        "$roots=@('C:\\Program Files (x86)\\Mythware','C:\\Program Files\\Mythware');"
        "$f=$null;"
        "foreach($r in $roots){ if(Test-Path $r){ $f=Get-ChildItem -Path $r -Recurse -Filter '%s' -ErrorAction SilentlyContinue | Select-Object -First 1; if($f){break} } }"
        "if(-not $f){ [Console]::Out.Write('NOTFOUND'); exit 1 }"
        "[Console]::Out.Write([Convert]::ToBase64String([IO.File]::ReadAllBytes($f.FullName)))"
    ) % name
    enc = base64.b64encode(ps.encode("utf-16-le")).decode()
    cmd = ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
           "-i", key, host, "powershell", "-NoProfile", "-EncodedCommand", enc]
    p = subprocess.run(cmd, capture_output=True)
    out = p.stdout.decode("latin1").strip()
    err = p.stderr.decode("latin1", "replace").strip()
    if not out or out.startswith("NOTFOUND"):
        print("FAIL", name, "rc=%d" % p.returncode, err[:400])
        return None
    raw = base64.b64decode(out)
    dst = os.path.join(OUTDIR, outname or name)
    with open(dst, "wb") as fh:
        fh.write(raw)
    print("%-18s %8d bytes  sha256=%s" % (os.path.basename(dst), len(raw), hashlib.sha256(raw).hexdigest()))
    print("   ->", dst)
    if err:
        print("   stderr:", err[:200])
    return dst

if __name__ == "__main__":
    for n in sys.argv[1:]:
        fetch(n)
