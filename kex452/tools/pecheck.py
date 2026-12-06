#!/usr/bin/env python3
"""pecheck.py dll...: clang port check - every DLL needs a non-zero PE TimeDateStamp.
Windows 9x KERNEL32 binds a shared-arena DLL's imports once and writes the imported DLLs' TimeDateStamps into the
import descriptors in shared memory; a later process reuses that binding only when the stamps match and are
non-zero. A KernelEx.dll with stamp 0 made kexbases.dll unloadable in every process after the first."""
import struct, sys
bad = 0
for f in sys.argv[1:]:
    d = open(f, 'rb').read(); ts = struct.unpack_from('<I', d, struct.unpack_from('<I', d, 60)[0] + 8)[0]
    print('%s: TimeDateStamp %#x' % (f, ts))
    if ts == 0: bad += 1
sys.exit(1 if bad else 0)
