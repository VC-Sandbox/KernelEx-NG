#!/usr/bin/env python3
"""reloc_pad.py FILE...: give a DLL whose .reloc section ends exactly on a page boundary at the end of the image one more page.

Windows 98's KERNEL32 (4.10.2222, bff8585c) looks for a zero word behind the last relocation block when it moves a DLL to another
address. If .reloc fills its last page completely and nothing follows it, that read faults and the program dies in LoadLibrary
(seen with a kexnt.dll whose .reloc was 0x18000 bytes: every copy loaded beside the first one). Other files stay as they are."""
import struct, sys

for path in sys.argv[1:]:
    b = bytearray(open(path, 'rb').read())
    pe = struct.unpack_from('<I', b, 60)[0]
    if b[pe:pe + 4] != b'PE\0\0' or struct.unpack_from('<H', b, pe + 24)[0] != 0x10b:
        continue
    va, size = struct.unpack_from('<2I', b, pe + 24 + 96 + 40)
    image = struct.unpack_from('<I', b, pe + 80)[0]
    if not size or (va + size) & 0xfff or va + size < image:
        continue
    n = struct.unpack_from('<H', b, pe + 6)[0]
    s = pe + 24 + struct.unpack_from('<H', b, pe + 20)[0] + 40 * (n - 1)
    vs, sva, rs, raw = struct.unpack_from('<4I', b, s + 8)
    if sva != va:
        sys.exit('%s: .reloc fills its last page and is not the last section' % path)
    struct.pack_into('<I', b, s + 8, vs + 0x1000)             # memory only: Windows fills the page with zeros
    struct.pack_into('<I', b, pe + 80, image + 0x1000)
    if struct.unpack_from('<I', b, pe + 88)[0]:               # the file had a checksum: make it right again
        struct.pack_into('<I', b, pe + 88, 0)
        c = 0
        for (w,) in struct.iter_unpack('<H', bytes(b) + b'\0' * (len(b) & 1)):
            c += w
            c = (c & 0xffff) + (c >> 16)
        struct.pack_into('<I', b, pe + 88, ((c & 0xffff) + (c >> 16)) + len(b))
    open(path, 'wb').write(b)
    print('reloc_pad: %s: one page added behind .reloc' % path)
