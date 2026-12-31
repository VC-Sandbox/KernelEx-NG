#!/bin/bash
# roshare.sh OUTDIR: builds ROSHARE.EXE, ROSHARED.DLL, ROSHAREH.DLL (see roshare.c). GNU ld keeps the import table in a writable section of its own;
# the browsers' linker puts it behind the constants in a read-only one: constants moved into .idata, section made read-only and named .rdata2.
P=$(cd "$(dirname "$0")" && pwd)/roshare.c; cd "$1" || exit 1
V="-Wl,--major-subsystem-version=6,--minor-subsystem-version=0,--major-os-version=6,--minor-os-version=0"; G="i686-w64-mingw32-gcc -O1 -static-libgcc -s $V"
$G -shared -DHELPER $P -o ROSHAREH.DLL && i686-w64-mingw32-ld --verbose -shared | sed '1,/^=====/d;/^=====/,$d' | sed '/^  \.idata /,/}/s/^    KEEP (SORT(\*)(\.idata\$2))/    *(.bigtab)\n    . = ALIGN(4096);\n&/' > roshare.ld || exit 1
$G -shared -DBIGDLL -Wl,--image-base=0x20000000,--dynamicbase,-T,roshare.ld $P ROSHAREH.DLL -o ROSHARED.DLL && $G $P -o ROSHARE.EXE -ladvapi32 || exit 1
python3 - <<'X'
import struct
b=bytearray(open('ROSHARED.DLL','rb').read()); l=struct.unpack_from('<I',b,0x3c)[0]; o=l+24+struct.unpack_from('<H',b,l+20)[0]
for i in range(struct.unpack_from('<H',b,l+6)[0]):
    p=o+40*i
    if b[p:p+7]==b'.idata\0': b[p:p+8]=b'.rdata2\0'; struct.pack_into('<I',b,p+36,0x40000040); struct.pack_into('<I',b,l+24+96+8,struct.unpack_from('<I',b,p+12)[0]+(4<<20)); struct.pack_into('<I',b,l+24+96+12,struct.unpack_from('<I',b,p+8)[0]-(4<<20)); print('import section %d KB'%(struct.unpack_from('<I',b,p+8)[0]>>10))
struct.pack_into('<I',b,l+88,0); open('ROSHARED.DLL','wb').write(b)
X
rm -f roshare.ld
