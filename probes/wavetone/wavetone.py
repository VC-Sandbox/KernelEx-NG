#!/usr/bin/env python3
"""wavetone.py OUT.DRV: assemble wavetone.S (GNU as, ld) and write it as a 16-bit NE driver. See wavetone.S."""
import math, os, struct, subprocess, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__)); out = sys.argv[1]
with tempfile.TemporaryDirectory() as t:
    with open(t + '/sine.inc', 'w') as f:
        f.write('sine:\n' + ''.join('\t.word %d\n' % round(16384 * math.sin(2 * math.pi * i / 1024)) for i in range(1024)))
    run = lambda *a: subprocess.run(a, check=True, stdout=subprocess.PIPE).stdout
    run('as', '--32', '-I', t, '-o', t + '/a.o', here + '/wavetone.S')
    run('ld', '-m', 'elf_i386', '-Ttext', '0', '-Tdata', '0', '--no-check-sections', '-e', '0', '-o', t + '/a.elf', t + '/a.o')
    seg = []
    for s in ('.text', '.data'):
        run('objcopy', '-O', 'binary', '-j', s, t + '/a.elf', t + '/s'); seg.append(open(t + '/s', 'rb').read())
    sym = {l.split()[2]: int(l.split()[0], 16) for l in run('nm', t + '/a.elf').decode().splitlines()}

mods = ['KERNEL', 'MMSYSTEM']
rel = []
for n, a in sorted(sym.items()):
    p = n.split('_')
    if p[0] == 'fx': rel.append(struct.pack('<BBHHH', 3, 1, a, mods.index(p[1]) + 1, int(p[2])))   # far pointer, import by ordinal
    elif p[0] == 'ds' and p[1].isdigit(): rel.append(struct.pack('<BBHBBH', 2, 0, a, 2, 0, 0))     # selector of segment 2
relocs = struct.pack('<H', len(rel)) + b''.join(rel)

pstr = lambda s, o=None: bytes([len(s)]) + s.encode() + (b'' if o is None else struct.pack('<H', o))
exports = ['WEP', 'DriverProc', 'widMessage', 'mxdMessage']
resident = pstr('WAVETONE', 0) + b''.join(pstr(e.upper(), i + 1) for i, e in enumerate(exports)) + b'\0'
nonres = pstr('wave,mixer:Test tone input', 0) + b'\0'
imp, modref = b'\0', b''
for m in mods: modref += struct.pack('<H', len(imp)); imp += pstr(m)
entry = bytes([len(exports), 1]) + b''.join(struct.pack('<BH', 1, sym[e]) for e in exports) + b'\0'

o_seg = 0x40; o_res = o_seg + 16; o_mod = o_res + len(resident); o_imp = o_mod + len(modref); o_ent = o_imp + len(imp)
ne = 0x80; pad = lambda b: b + b'\0' * (-len(b) % 16)
head_len = o_ent + len(entry); o_non = ne + head_len
p1 = (o_non + len(nonres) + 15) & ~15
body1 = pad(seg[0] + relocs); p2 = p1 + len(body1)
segtab = struct.pack('<4H', p1 >> 4, len(seg[0]), 0x0140, len(seg[0])) + struct.pack('<4H', p2 >> 4, len(seg[1]), 0x0041, len(seg[1]))
hdr = struct.pack('<2sBBHHIHHHHHHHHHHHHHHHHIHHHBBHHHH', b'NE', 5, 60, o_ent, len(entry), 0, 0x8001, 2, 0, 0, sym['LibMain'], 1, 0, 0,
                  2, len(mods), len(nonres), o_seg, o_res, o_res, o_mod, o_imp, o_non, 0, 4, 0, 2, 0, 0, 0, 0, 0x30a)
assert len(hdr) == 0x40
mz = struct.pack('<2s13H', b'MZ', 0x80, 1, 0, 4, 0, 0xffff, 0, 0xb8, 0, 0, 0, 0x40, 0).ljust(0x3c, b'\0') + struct.pack('<I', ne)
mz += bytes.fromhex('b8014ccd21')                            # started in DOS: just end
f = mz.ljust(ne, b'\0') + hdr + segtab + resident + modref + imp + entry + nonres
open(out, 'wb').write(f.ljust(p1, b'\0') + body1 + seg[1])
print(out, 'code', len(seg[0]), 'data', len(seg[1]), 'relocations', len(rel))
