import os
files = [r"captures\re-static-signin.md", r"captures\re-dynamic-signin.md",
         r"captures\teacher-recovery.md", r"captures\signin_packets_hex.txt",
         r"captures\PROTOCOL.md", r"README.md"]
for f in files:
    b = open(f, 'rb').read()
    res = []
    for enc in ('utf-8', 'gbk'):
        try:
            b.decode(enc)
            res.append(enc + ':OK')
        except Exception:
            res.append(enc + ':FAIL')
    print(f, len(b), ' '.join(res), 'crlf=%d lf=%d' % (b.count(b'\r\n'), b.count(b'\n')))
