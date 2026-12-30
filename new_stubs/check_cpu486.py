#!/usr/bin/env python3
"""check_cpu486.py OBJDUMP file... - fail if a binary we ship has instructions a 486 cannot execute.

Windows 98 SE runs on a 486DX (with FPU), so KernelEx-NG must too: 486, Pentium (P5: no CMOV, no MMX), Pentium MMX,
Pentium Pro/II and later. Flagged (objdump mnemonics):
  P5   cpuid, rdtsc(p), rdmsr, wrmsr, rdpmc, rsm, cmpxchg8b
  P6   cmovCC, fcmovCC, fcomi(p), fucomi(p), long NOP 0F 1F (nopl/nopw), sysenter, sysexit
  MMX/SSE and later: any %mm/%xmm/%ymm operand, emms, fxsave, fxrstor, prefetch*, lfence/mfence/sfence, clflush, movnti
Allowed only inside functions whose name contains "cpu486_guarded" (kexnt cpu_ext.c, fwdload_pic.c, tests/cpu486.h):
each one is called only after a run-time check (EFLAGS ID bit, then the CPUID feature bit).
PE files are disassembled by OBJDUMP; Windows 98 VxDs (LE) by the host's GNU objdump (-b binary -m i386).
A directory argument means every MZ file below it (the assembled ISO tree: make iso runs it on build/iso, so nothing
on the CD escapes it). Skipped there, by design, because they need a newer CPU themselves and KEXSETUP / kextest do
not use them on one without SSE2: WIN10/* (Windows 10's DLLs, supplied by the builder), TESTS/ucrtbase.dll (the same)
and TESTS/ucrttest.exe (tests that ucrtbase.dll)."""
import os, re, shutil, struct, subprocess, sys, tempfile

GUARD = 'cpu486_guarded'
# kexnt's msvcrt _libm_sse2_* replacements (msvcrt_ext.c): SSE2 by definition - only programs compiled for SSE2 call
# them, and those programs cannot run on an older CPU anyway.
SSE2_CALLERS_ONLY = {'_kex_c_libm_sqrt', '_kex_c_libm_exp', '_kex_c_libm_pow', '_kex_c_libm_log', '_kex_c_libm_log10'}
BAD = re.compile(r'\s(cmov[a-z]+|fcmov[a-z]+|fu?comip?|cpuid|rdtscp?|rdmsr|wrmsr|rdpmc|rsm|cmpxchg8b|nop[lw]|'
                 r'sysenter|sysexit|emms|fxsave|fxrstor|prefetch[a-z0-9]*|[lms]fence|clflush|movnti)\b'
                 r'|(%[xy]?mm[0-9])')


def le_code(path):
    """Executable objects of a Windows 98 VxD (LE executable) as one blob, or None if the file is not LE."""
    d = open(path, 'rb').read()
    if d[:2] != b'MZ' or len(d) < 0x40:
        return None
    le = struct.unpack_from('<I', d, 0x3c)[0]
    if d[le:le + 2] != b'LE':
        return None
    page_size, = struct.unpack_from('<I', d, le + 0x28)
    obj_off, nobj, map_off = struct.unpack_from('<III', d, le + 0x40)
    data_pages, = struct.unpack_from('<I', d, le + 0x80)
    blobs = []
    for i in range(nobj):
        vsize, base, flags, map_idx, npages, _ = struct.unpack_from('<IIIIII', d, le + obj_off + 24 * i)
        if not flags & 0x4:                                       # executable object
            continue
        for p in range(npages):
            e = d[le + map_off + 4 * (map_idx - 1 + p): le + map_off + 4 * (map_idx + p)]
            num = (e[0] << 16) | (e[1] << 8) | e[2]              # LE page map: 24-bit page number, big endian
            blobs.append(d[data_pages + (num - 1) * page_size: data_pages + num * page_size])
    return b''.join(blobs)


def disasm(objdump, f):
    code = le_code(f)
    if code is None:
        d = open(f, 'rb').read(0x1000)
        o = struct.unpack_from('<I', d, 0x3c)[0] if len(d) >= 0x40 else 0
        if d[:2] == b'MZ' and d[o:o + 4] != b'PE\0\0':
            sys.exit(f'check_cpu486: {f}: neither PE nor LE - not checked; add support before shipping it')
        r = subprocess.run([objdump, '-d', f], capture_output=True, text=True)
        if r.returncode or 'file format' not in r.stdout:
            sys.exit(f'check_cpu486: cannot disassemble {f}: {r.stderr.strip()[:200]}')
        return r.stdout
    gnu = shutil.which('objdump')                                # host binutils: supports raw i386 binaries
    if not gnu:
        sys.exit('check_cpu486: need the host GNU objdump to check the VxD ' + f)
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as t:
        t.write(code)
    try:
        r = subprocess.run([gnu, '-D', '-b', 'binary', '-m', 'i386', t.name], capture_output=True, text=True)
    finally:
        os.unlink(t.name)
    if r.returncode:
        sys.exit(f'check_cpu486: cannot disassemble {f}: {r.stderr.strip()[:200]}')
    return r.stdout


def scan(objdump, f):
    fn, hits = '?', {}
    for line in disasm(objdump, f).splitlines():
        m = re.match(r'^[0-9a-f]+ <(.*)>:$', line)
        if m:
            fn = m.group(1)
            continue
        if '\t' not in line or GUARD in fn or fn in SSE2_CALLERS_ONLY:
            continue
        m = BAD.search(line)
        if m:
            ins = m.group(1) or 'mmx/sse register'
            hits.setdefault(fn, {}).setdefault(ins, 0)
            hits[fn][ins] += 1
    return hits


NEEDS_SSE2 = ('WIN10/', 'TESTS/UCRTBASE.DLL', 'TESTS/UCRTTEST.EXE')


def expand(args):
    for a in args:
        if not os.path.isdir(a):
            yield a
            continue
        for root, _, names in os.walk(a):
            for n in sorted(names):
                p = os.path.join(root, n)
                rel = os.path.relpath(p, a).replace(os.sep, '/').upper()
                with open(p, 'rb') as fh:
                    if fh.read(2) != b'MZ':
                        continue
                if rel.startswith(NEEDS_SSE2[0]) or rel in NEEDS_SSE2[1:]:
                    print(f'check_cpu486: {p}: skipped (needs an SSE2 CPU by nature; not installed or used without one)')
                    continue
                yield p


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    bad = 0
    files = list(expand(sys.argv[2:]))
    for f in files:
        for fn, d in scan(sys.argv[1], f).items():
            print(f"check_cpu486: {f}: {fn}: " + ', '.join(f"{k} x{v}" for k, v in sorted(d.items())))
            bad += 1
    if bad:
        print('check_cpu486: 586/686/MMX/SSE instructions found - Windows 98 also runs on a 486: build with '
              '$(CPUFLAGS), link the CRT from third_party/mingw-crt486, or call the instruction from a '
              f'"{GUARD}" function after a CPUID check')
        sys.exit(1)
    print(f'check_cpu486: {len(files)} files OK for a 486')


main()
