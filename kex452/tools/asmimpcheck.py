#!/usr/bin/env python3
"""asmimpcheck.py file.s...: clang port check for MSVC-style __asm blocks.

clang compiles a reference to an imported (dllimport) function inside an __asm block - for example
"call dword ptr [SendMessageA]" or "call GetProcessHeap" - by loading the import slot address into a free
register BEFORE the block, which silently clobbers registers the hand-written assembly relies on. VC6 used the
import slot directly. This lists every __imp_ load in the instructions that lead into an inline-asm block
(#APP marker in clang -S output). Exit code 1 if any is found."""
import re, sys
bad = 0
for path in sys.argv[1:]:
    lines = open(path, errors='replace').read().splitlines()
    func = '?'
    for i, l in enumerate(lines):
        m = re.match(r'^(\S+):\s*(#.*)?$', l)
        if m and not l.startswith(('.', 'L')): func = m.group(1)
        if l.strip() == '#APP':
            j = i - 1
            while j >= 0 and lines[j].strip() not in ('#NO_APP',) and not re.match(r'^\S+:', lines[j]):
                if '__imp_' in lines[j] and re.search(r'\bmov', lines[j]):
                    print('%s: %s: %s' % (path, func, lines[j].strip())); bad += 1
                j -= 1
sys.exit(1 if bad else 0)
