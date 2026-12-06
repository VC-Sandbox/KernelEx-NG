#!/usr/bin/env python3
"""k95gen.py OUT.c DIR98 DIR95 KEXLIST...: generate apilibs/kexbases/k95/k95_apilist.c - the API tables kexbases adds
on Windows 95 only, so that programs written for Windows 98 find the functions Windows 98 added.

For each DLL in DLLS, every function the Windows 98 DLL exports by name and the Windows 95 DLL does not is handled
like this (DIR98/DIR95 hold the two systems' DLLs, any file name case; only facts are read from them - names,
argument counts and the return value of Windows 98's own "not implemented" stubs - no code is copied):

  * already provided by KernelEx (a DECL_API in one of the KEXLIST apilist files)   -> nothing to do
  * implemented for Windows 95 in common/k95imp.c (K95IMP)                           -> that function
  * implemented for Windows 95 in apilibs/kexbases/k95/*.c (K95API)                  -> that function
    (a K95API is listed even when 95 has the function: it replaces 95's for programs, e.g. CryptReleaseContext)
  * Windows 98 itself only has a stub ("xor eax,eax / mov cl,N / jmp stub")          -> the same stub on 95:
    UNIMPL_FUNC with the same CL (argument count + return value code), so the call behaves exactly as on 98
  * a real function on Windows 98 that 95 cannot do yet                              -> a failing stub
    (ERROR_CALL_NOT_IMPLEMENTED, returns 0); listed in the generated file as "not implemented on 95"

Argument counts of real functions come from the llvm-mingw import libraries (_Name@N); a name without one is left
out (the program then reports it missing, as before)."""
import sys, os, re, struct, subprocess

LLVM = os.environ.get('LLVM', '/home/claude/tc/llvm-mingw-20250114-msvcrt-ubuntu-20.04-x86_64')
DLLS = ['KERNEL32', 'USER32', 'GDI32', 'ADVAPI32', 'SHELL32', 'COMCTL32', 'COMDLG32', 'IMM32', 'RASAPI32', 'SHLWAPI', 'NTDLL']

def pe_exports(path):
    d = open(path, 'rb').read(); o = struct.unpack_from('<I', d, 60)[0]; opt = o + 24
    base = struct.unpack_from('<I', d, opt + 28)[0]
    ns = struct.unpack_from('<H', d, o + 6)[0]; osz = struct.unpack_from('<H', d, o + 20)[0]
    secs = sorted((struct.unpack_from('<8sIIII', d, opt + osz + i * 40) for i in range(ns)), key=lambda x: -x[2])
    def r2o(r):
        for n, vs, va, rs, ro in secs:
            if va <= r: return r - va + ro
    def s(r): x = r2o(r); return d[x:d.index(b'\0', x)].decode('latin-1')
    er, esz = struct.unpack_from('<II', d, opt + 96); e = r2o(er)
    eb, nf, nn, af, an, ao = struct.unpack_from('<IIIIII', d, e + 16)
    out = {}
    for i in range(nn):
        nm = s(struct.unpack_from('<I', d, r2o(an) + 4 * i)[0])
        rva = struct.unpack_from('<I', d, r2o(af) + 4 * struct.unpack_from('<H', d, r2o(ao) + 2 * i)[0])[0]
        fwd = er <= rva < er + esz
        out[nm] = (base + rva, None if fwd else d[r2o(rva):r2o(rva) + 16], fwd)
    return out

def stub_cl(code):
    """CL of a Windows 98 'not implemented' stub: 33 C0 (xor eax,eax) B1 nn (mov cl,nn) E9/EB (jmp)."""
    if code and code[0:2] == b'\x33\xc0' and code[2] == 0xb1 and code[4] in (0xe9, 0xeb):
        return code[3]
    return None

def find_dll(d, name):
    for f in os.listdir(d):
        if f.upper() in (name.upper(), 'SYS_' + name.upper()):
            return os.path.join(d, f)
    raise SystemExit('%s not found in %s' % (name, d))

def k95api_names(folder):
    out = {}
    for f in sorted(os.listdir(folder)):
        if f.endswith('.c') and f != 'k95_apilist.c':
            txt = open(os.path.join(folder, f)).read()
            for m in re.finditer(r'K95API\("(\w+)",\s*[\w*]+,\s*(\w+),\s*(\d+),', txt):
                out[m.group(2)] = (m.group(1).upper(), int(m.group(3)))
            for m in re.finditer(r'K95CDECL\("(\w+)",\s*(\w+)\)', txt):     # cdecl: symbol _k95_<name>
                out[m.group(2)] = (m.group(1).upper(), None)
    return out

def stdcall_sizes(dll):
    lib = os.path.join(LLVM, 'i686-w64-mingw32', 'lib', 'lib%s.a' % dll.lower())
    out = subprocess.run([os.path.join(LLVM, 'bin', 'llvm-nm'), lib], capture_output=True, text=True).stdout
    return {m.group(1): int(m.group(2)) for m in re.finditer(r' T _(\w+)@(\d+)$', out, re.M)}

def kex_names(files):
    names = {}
    for f in files:
        txt = open(f, encoding='latin-1').read()
        dll = re.search(r'DECL_TAB\("(\w+)\.dll"', txt, re.I)
        tab = (dll.group(1).upper() if dll else os.path.basename(os.path.dirname(f)).upper())
        names.setdefault(tab, set()).update(re.findall(r'DECL_API\("(\w+)"', txt))
    return names

def k95imp_names(path):
    txt = open(path).read()
    return {m.group(2): (m.group(1).upper(), int(m.group(3))) for m in
            re.finditer(r'K95IMP\("(\w+)",\s*\w+,\s*(\w+),\s*(\d+),', txt)}

def main():
    outp, dir98, dir95 = sys.argv[1:4]; kexlist = sys.argv[4:]
    kex = kex_names(kexlist)
    here = os.path.dirname(os.path.abspath(__file__))
    imp = k95imp_names(os.path.join(here, '..', 'common', 'k95imp.c'))
    api = k95api_names(os.path.join(here, '..', 'apilibs', 'kexbases', 'k95'))
    lines = ['/* GENERATED by tools/k95gen.py - do not edit. Windows 95 port (GPL v2). */',
             '/* API tables kexbases adds on Windows 95 only: the functions Windows 98 added to these DLLs. */',
             '#include "common.h"', '#include "kexcoresdk.h"', '']
    tables = []; report = []
    for dll in DLLS:
        e98 = pe_exports(find_dll(dir98, dll + '.DLL')); e95 = pe_exports(find_dll(dir95, dll + '.DLL'))
        sizes = stdcall_sizes(dll); entries = []
        own = {nm for nm, (d, n) in api.items() if d == dll}
        # an export whose name is decorated ("_SHGetInstanceExplorer@4") is implemented under the bare name
        undec = {nm: re.sub(r'@\d+$', '', nm) for nm in set(e98) - set(e95) if re.search(r'@\d+$', nm)}
        for nm, bare in undec.items():
            if bare in own:
                own.discard(bare)
                own.add(nm)
                api[nm] = api[bare]
        for nm in sorted((set(e98) - set(e95)) | own):
            if nm in kex.get(dll, ()):
                continue
            if nm in own:
                ident = re.sub(r'@\d+$', '', nm)
                if api[nm][1] is None:
                    lines.append('extern "C" void k95sym_%s(void) __asm__("_k95_%s");' % (ident, ident))
                else:
                    lines.append('extern "C" void k95sym_%s(void) __asm__("_k95_%s@%d");' % (ident, ident, api[nm][1]))
                entries.append((nm, 'k95sym_%s' % ident)); report.append('%s.%s: k95/*.c' % (dll, nm)); continue
            va, code, fwd = e98[nm]
            if nm in imp and imp[nm][0] == dll:
                lines.append('extern "C" void k95sym_%s(void) __asm__("_%s@%d");' % (nm, nm, imp[nm][1]))
                entries.append((nm, 'k95sym_%s' % nm)); report.append('%s.%s: k95imp.c' % (dll, nm)); continue
            cl = None if fwd else stub_cl(code)
            if cl is not None:
                lines.append('UNIMPL_FUNC(%s_%s, 0x%02x); /* as on Windows 98 */' % (dll, nm, cl))
                entries.append((nm, '%s_%s_stub' % (dll, nm))); continue
            if nm in sizes and sizes[nm] % 4 == 0 and sizes[nm] // 4 < 16:
                lines.append('UNIMPL_FUNC(%s_%s, %d); /* real on Windows 98 - not implemented on 95 */' % (dll, nm, sizes[nm] // 4))
                entries.append((nm, '%s_%s_stub' % (dll, nm))); report.append('%s.%s: not implemented on 95' % (dll, nm)); continue
            report.append('%s.%s: left out (no argument count)' % (dll, nm))
        if entries:
            lines.append('')
            lines.append('static const apilib_named_api k95_%s_named_apis[] =' % dll.lower())
            lines.append('{')
            for nm, fn in sorted(entries):
                lines.append('\tDECL_API("%s", %s),' % (nm, fn))
            lines.append('};')
            lines.append('')
            tables.append(dll)
    lines.append('static const apilib_unnamed_api k95_no_ordinal_apis[] = { { 0, 0 } };')
    lines.append('')
    lines.append('/* the tables, terminated by an empty entry; fill_apitable() appends them on Windows 95 */')
    lines.append('extern "C" const apilib_api_table k95_api_tables[] =')
    lines.append('{')
    for dll in tables:
        lines.append('\t{ "%s.DLL", k95_%s_named_apis, sizeof(k95_%s_named_apis) / sizeof(apilib_named_api), '
                     'k95_no_ordinal_apis, 0 },' % (dll, dll.lower(), dll.lower()))
    lines.append('\t{ NULL, NULL, 0, NULL, 0 }')
    lines.append('};')
    lines.append('')
    lines.append('/* report:')
    lines += [' *   ' + r for r in report]
    lines.append(' */')
    open(outp, 'w', newline='\r\n').write('\n'.join(lines) + '\n')
    print('%s: %d tables, %d notes' % (outp, len(tables), len(report)))

main()
