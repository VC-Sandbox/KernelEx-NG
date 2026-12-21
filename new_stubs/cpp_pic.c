/*
 * cpp_pic.c - KernelEx-NG build NEXT: MSVCP60.DLL for Windows XP's ink component when the machine has none.
 *
 * INKOBJ.DLL, WISPTIS.EXE and INKDIV.DLL (Office 2010's disc; ink_ext.c) import two functions of MSVCP60.DLL, the constructor and
 * destructor of std::_Lockit (one process-wide lock). Windows XP has that DLL, a clean Windows 98 SE has not, and Office does not
 * bring it. A file of that name in SYSTEM would be found by every program that needs the whole MSVCP60, so kexnt's two functions
 * are in a DLL of their own name, KERNELEX\\KEXCPP60.DLL (stubs/kexcpp60.c), and only this answers for them: KERNEL32 asks
 * IsKnownDLL(name) before it searches for a DLL (sxs_pic.c); for the name MSVCP60, in a process that has one of the three
 * modules (a module is in the process's list before its imports are loaded), and when Windows' own search finds no
 * MSVCP60.DLL, the name becomes that path. A real MSVCP60.DLL anywhere on the search path is used as before.
 *
 * Copied into the shared page after sxs_pic.c's: position independent, same rules (check_pic.py).
 */
#include <windows.h>

typedef struct cpp_ctx {
    BYTE ***ppdbcur, ***ppmte;
    BOOL (WINAPI *next)(char *, const char *);
    BOOL (WINAPI *badread)(const void *, UINT_PTR);
    DWORD (WINAPI *search)(LPCSTR, LPCSTR, LPCSTR, DWORD, LPSTR, LPSTR *);
    DWORD (WINAPI *gle)(void); void (WINAPI *sle)(DWORD);
    volatile LONG redirects;
    char s_name[12], s_mod[3][16], path[MAX_PATH];     /* "MSVCP60.DLL"; "\\INKOBJ.DLL" ...; full path of KEXCPP60.DLL */
} cpp_ctx;

#define PIC __attribute__((section(".text$kxpic7"), used, noinline, optimize("no-tree-loop-distribute-patterns")))

__attribute__((section(".text$kxpic6"), used, noinline))
void kxpic_cpp_start(void) { }

static PIC int clc(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
/* does the path s end in t (any case)? */
static PIC int ends(const char *s, const char *t)
{
    DWORD a = 0, b = 0, i;
    while (((volatile const char *)s)[a] && a < 1024) a++;
    while (((volatile const char *)t)[b]) b++;
    if (a < b) return 0;
    for (i = 0; i < b; i++) if (clc(s[a - b + i]) != clc(t[i])) return 0;
    return 1;
}
BOOL WINAPI PIC kxpic_cpp_known(cpp_ctx *c, char *name, const char *ext)
{
    BYTE *pdb, *mr, *imte, **tab; const char *fn; DWORD i, n, e; char buf[MAX_PATH]; char *fp;
    if (!name) goto next;
    for (i = 0; i < 7; i++) if (clc(name[i]) != clc(c->s_name[i])) goto next;                       /* MSVCP60 */
    if (name[7]) for (; i < 12; i++) if (clc(name[i]) != clc(c->s_name[i])) goto next;               /* ... .DLL, end */
    if (!name[7] && ext && !(clc(ext[0]) == 'd' && clc(ext[1]) == 'l' && clc(ext[2]) == 'l' && !ext[3])) goto next;
    if (!c->ppdbcur || !*c->ppdbcur || !(pdb = **c->ppdbcur) || !(tab = *c->ppmte)) goto next;
    mr = *(BYTE **)(pdb + 0x4C);                       /* PDB98.MODREFlist; MODREF: next +0, module table index +10h */
    for (n = 0; mr && n < 512; n++, mr = *(BYTE **)mr) {
        if (c->badread(mr, 0x14) || c->badread(tab + *(WORD *)(mr + 0x10), 4)) goto next;
        imte = tab[*(WORD *)(mr + 0x10)];
        if (!imte || c->badread(imte, 0x10)) continue;
        fn = *(const char **)(imte + 0x0C);
        if (!fn || c->badread(fn, 4)) continue;
        for (i = 0; i < 3; i++) if (ends(fn, c->s_mod[i])) break;
        if (i == 3) continue;
        e = c->gle();
        i = c->search(NULL, c->s_name, NULL, MAX_PATH, buf, &fp);
        c->sle(e);
        if (i) goto next;                              /* a real one exists: Windows loads it */
        for (i = 0; c->path[i]; i++) ((volatile char *)name)[i] = c->path[i];
        ((volatile char *)name)[i] = 0;
        c->redirects++;
        return TRUE;
    }
next:
    return c->next(name, ext);
}

__attribute__((section(".text$kxpic8"), used, noinline))
void kxpic_cpp_end(void) { }
