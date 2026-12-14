#!/bin/sh
# Build ZEN2FIX.EXE (Win32 console, PE subsystem 4.0, i586 without SSE, imports KERNEL32 only) and the host test.
set -e
cd "$(dirname "$0")"
OUT=${OUT:-.}
i686-w64-mingw32-gcc -Os -march=i586 -mno-sse -mno-mmx -fno-builtin -fno-stack-protector -nostdlib -Wall \
  -Wl,--subsystem,console:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 \
  -Wl,--disable-dynamicbase -Wl,--disable-nxcompat -e _start \
  -o "$OUT/ZEN2FIX.EXE" zen2fix.c z2core.c -lkernel32
if i686-w64-mingw32-objdump -d "$OUT/ZEN2FIX.EXE" | grep -qE 'xmm|mm[0-7]'; then echo "SSE/MMX found" >&2; exit 1; fi
i686-w64-mingw32-objdump -p "$OUT/ZEN2FIX.EXE" | grep "DLL Name"
gcc -O1 -Wall -o "$OUT/z2hosttest" hosttest.c z2core.c
