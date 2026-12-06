"""Deeper per-flow analysis of Mythware traffic in a pcapng capture."""
import sys, struct, collections
from importlib import import_module
mod = import_module('_analyze')
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def flows(path):
    idbs, packets = mod.parse(path)
    out = collections.OrderedDict()
    for tsr, iface, data in packets:
        r = mod.ip4(data)
        if not r:
            continue
        src, dst, proto, poff, tot = r
        if proto != 17 or len(data) < poff + 8:
            continue
        sport, dport, ulen = struct.unpack_from('>HHH', data, poff)
        payload = data[poff + 8: poff + ulen]
        key = (src, sport, dst, dport)
        e = out.setdefault(key, {'n': 0, 'lens': collections.Counter(), 'first': None, 'last': None,
                                 'tags': collections.Counter(), 'payloads': []})
        e['n'] += 1
        e['lens'][len(payload)] += 1
        tag = payload[:4].decode('latin-1')
        e['tags'][tag] += 1
        if e['first'] is None:
            e['first'] = tsr
        e['last'] = tsr
        if len(e['payloads']) < 3:
            e['payloads'].append(payload)
    return idbs, out

def ip_offsets(payload):
    hits = []
    for off in range(0, min(len(payload) - 3, 160)):
        b = payload[off:off + 4]
        if b[0] in (10, 172, 192, 224, 225, 239) and b[1] in (0, 16, 24, 50, 2, 255):
            hits.append('%+0x=%d.%d.%d.%d' % (off, b[0], b[1], b[2], b[3]))
    return hits

def main(path):
    idbs, fs = flows(path)
    print('idbs', idbs)
    for k, e in fs.items():
        print('\n=== %s:%s -> %s:%s  n=%d  tags=%s  lens=%s' % (
            k[0], k[1], k[2], k[3], e['n'], dict(e['tags']), dict(e['lens'])))
        print('    first_ts=%d last_ts=%d' % (e['first'], e['last']))
        for i, p in enumerate(e['payloads']):
            print('    [%d] len=%d hex=%s' % (i, len(p), p.hex()))
            print('        ip-ish: %s' % ', '.join(ip_offsets(p)))

if __name__ == '__main__':
    main(sys.argv[1])
