import re, os
p = r"C:\Users\admin\Documents\deepseek-harness\default-workspace\ovp-mythware\captures\TeacherMain.exe"
d = open(p, 'rb').read()
pats = {'gbk 签到': '签到'.encode('gbk'), 'utf16 签到': '签到'.encode('utf-16-le'),
        'gbk 签退': '签退'.encode('gbk'), 'gbk 点名': '点名'.encode('gbk'),
        'utf16 签到标题': '学生签到必须提供学号和姓名'.encode('utf-16-le')}
for name, pat in pats.items():
    idx = [m.start() for m in re.finditer(re.escape(pat), d)]
    print(f"{name}: {len(idx)} hits at {[hex(i) for i in idx[:10]]}")
    for i in idx[:3]:
        seg = d[max(0,i-160):i+200]
        print('   ', seg.decode('gbk', 'replace').replace('\x00','')[:200].replace('\n',' '))
