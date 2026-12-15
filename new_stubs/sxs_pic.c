/*
 * sxs_pic.c - KernelEx-NG build 206: DLLs of a program's private side-by-side assembly (Windows XP loader rule).
 *
 * Google Chrome keeps chrome_elf.dll - the first static import of chrome.exe - in its version folder
 * (Application\159.0.8154.59\chrome_elf.dll) and tells Windows where it is with manifests: chrome.exe's embedded
 * manifest depends on the assembly "159.0.8154.59" (no publicKeyToken = a private assembly), and
 * Application\159.0.8154.59\159.0.8154.59.manifest lists <file name='chrome_elf.dll'/>. Windows XP and later load the
 * listed DLL from the assembly folder. Windows 98's loader searches only the program's folder, the current folder,
 * SYSTEM, WINDOWS and PATH: "CHROME.EXE is linked to missing DLL CHROME_ELF.DLL" (error 1157), Chrome never starts.
 *
 * KERNEL32 asks IsKnownDLL(name, ext) before it searches for a DLL by name; KernelEx 4.5 routes that call through its
 * table (KernelEx_dataseg.jtab[JTAB_KNO_DLL], core/resolver.cpp IsKnownKexDLL), which may replace the name with a full
 * path. kxpic_sxs_known is chained in front of it (veh_ext.c sxs_install): for a process whose EXE is built for NT 5+
 * (MajorSubsystemVersion >= 5 - Windows 9x programs never reach the rest), it reads once per process the EXE's
 * manifest (resource 24), and for each private dependent assembly N the file <exe folder>\N\N.manifest; a DLL name
 * listed there by <file name=...> becomes <exe folder>\N\<file>. Everything else goes on to KernelEx unchanged.
 *
 * Runs in every process inside the loader (copied into a shared page): position independent - no globals, no string
 * literals (the strings are in the context), no library calls (KERNEL32 functions through the context, read from its
 * export table); sections .text$kxpic3 (start) .. .text$kxpic5 (end), checked by check_pic.py.
 */
#include <windows.h>

#define SXS_MAX 12
typedef struct sxs_ent { char path[MAX_PATH]; char file[64]; } sxs_ent;
typedef struct sxs_cache { DWORD state; DWORD n; sxs_ent e[SXS_MAX]; } sxs_cache;   /* state: 1 none, 2 entries */
typedef struct sxs_ctx {
    DWORD magic;
    BYTE ***ppdbcur;                                  /* KERNEL32's variable -> the current-PDB pointer -> PDB */
    BYTE ***ppmte;                                    /* KERNEL32's module table (IMTE**) variable */
    BOOL (WINAPI *next)(char *, const char *);        /* KernelEx's IsKnownKexDLL */
    HANDLE (WINAPI *cfile)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
    BOOL (WINAPI *rfile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
    BOOL (WINAPI *cclose)(HANDLE);
    BOOL (WINAPI *badread)(const void *, UINT_PTR);
    LPVOID (WINAPI *valloc)(LPVOID, SIZE_T, DWORD, DWORD);
    void *(__cdecl *psget)(int);
    int (__cdecl *psset)(int, void *);
    int ps_slot;
    volatile LONG calls, procs, redirects, files;     /* diagnostics (all processes) */
    volatile LONG why[8];                             /* build() exits: 0 no MODREF, 1 table, 2 IMTE, 3 headers, 4 alloc, 5 9x program, 6 no manifest, 7 no folder */
    char s_dep[20], s_ident[20], s_pkt[16], s_name[8], s_file[8], s_man[12], s_bs[4];   /* dependentAssembly
                                                      assemblyIdentity publicKeyToken name= <file .manifest \ */
} sxs_ctx;

#define PIC __attribute__((section(".text$kxpic4"), used, noinline, optimize("no-tree-loop-distribute-patterns")))

__attribute__((section(".text$kxpic3"), used, noinline))
void kxpic_sxs_start(void) { }

static PIC int lc(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
static PIC DWORD slen(const char *s) { volatile DWORD n = 0; while (s[n]) n++; return n; }
/* find needle (case-insensitive) in [p, end); returns position or NULL */
static PIC const char *find(const char *p, const char *end, const char *needle)
{
    DWORD n = slen(needle), i;
    for (; p + n <= end; p++) {
        for (i = 0; i < n && lc(p[i]) == lc(needle[i]); i++) ;
        if (i == n) return p;
    }
    return NULL;
}
/* value of attribute `attr` (e.g. "name=") inside the tag [p, end): copies up to cap-1 chars, returns length or 0 */
static PIC DWORD attr(const char *p, const char *end, const char *a, char *out, DWORD cap)
{
    const char *q = p; DWORD n = 0; char quote;
    for (;;) {
        q = find(q, end, a);
        if (!q) return 0;
        if (q == p || q[-1] == ' ' || q[-1] == '\t' || q[-1] == '\r' || q[-1] == '\n') break;   /* not "xname=" */
        q++;
    }
    q += slen(a);
    if (q >= end || (*q != '"' && *q != '\'')) return 0;
    quote = *q++;
    while (q < end && *q != quote && n + 1 < cap) ((volatile char *)out)[n++] = *q++;
    if (q >= end || *q != quote) return 0;
    ((volatile char *)out)[n] = 0;
    return n;
}
static PIC void cat(char *d, DWORD *n, const char *s, DWORD cap) { while (*s && *n + 1 < cap) ((volatile char *)d)[(*n)++] = *s++; ((volatile char *)d)[*n] = 0; }

/* the EXE's manifest resource (type 24, first name, first language) in its mapped image */
static PIC const char *exe_manifest(sxs_ctx *c, BYTE *base, IMAGE_NT_HEADERS32 *nt, DWORD *len)
{
    DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress, i, lvl;
    BYTE *root, *dir; IMAGE_RESOURCE_DIRECTORY_ENTRY *e; IMAGE_RESOURCE_DATA_ENTRY *d; DWORD off = 0;
    if (!rva || c->badread(base + rva, 16)) return NULL;
    root = base + rva; dir = root;
    for (lvl = 0; lvl < 3; lvl++) {
        IMAGE_RESOURCE_DIRECTORY *rd = (IMAGE_RESOURCE_DIRECTORY *)dir; DWORD cnt;
        if (c->badread(rd, 16)) return NULL;
        cnt = (DWORD)rd->NumberOfNamedEntries + rd->NumberOfIdEntries;
        e = (IMAGE_RESOURCE_DIRECTORY_ENTRY *)(rd + 1);
        if (c->badread(e, cnt * 8) || !cnt) return NULL;
        if (lvl == 0) {                                  /* type 24 among the ID entries */
            for (i = rd->NumberOfNamedEntries; i < cnt; i++) if (!(e[i].Name & 0x80000000UL) && (e[i].Name & 0xFFFF) == 24) break;
            if (i >= cnt) return NULL;
            off = e[i].OffsetToData;
        } else off = e[0].OffsetToData;
        if (lvl < 2) { if (!(off & 0x80000000UL)) return NULL; dir = root + (off & 0x7FFFFFFFUL); }
    }
    if (off & 0x80000000UL) return NULL;
    d = (IMAGE_RESOURCE_DATA_ENTRY *)(root + off);
    if (c->badread(d, 16) || !d->Size || d->Size > 0x10000 || c->badread(base + d->OffsetToData, d->Size)) return NULL;
    *len = d->Size;
    return (const char *)(base + d->OffsetToData);
}
/* add the files of private assembly `name` (folder <dir>\name, manifest <dir>\name\name.manifest) */
static PIC void add_assembly(sxs_ctx *c, sxs_cache *k, const char *dir, DWORD dl, const char *name, char *buf, DWORD bufcap)
{
    char path[MAX_PATH]; DWORD n = 0, got = 0, i; HANDLE h; const char *p, *end;
    for (i = 0; i < dl && n + 1 < MAX_PATH; i++) ((volatile char *)path)[n++] = dir[i];
    path[n] = 0;
    cat(path, &n, name, MAX_PATH); cat(path, &n, c->s_bs, MAX_PATH);
    {   DWORD folder = n; cat(path, &n, name, MAX_PATH); cat(path, &n, c->s_man, MAX_PATH);
        if (n + 1 >= MAX_PATH) return;
        h = c->cfile(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) return;
        if (!c->rfile(h, buf, bufcap - 1, &got, NULL)) got = 0;
        c->cclose(h);
        c->files++;
        p = buf; end = buf + got;
        while (p < end && k->n < SXS_MAX && (p = find(p, end, c->s_file)) != NULL) {
            const char *te = p; char f[64]; DWORD fl;
            while (te < end && *te != '>') te++;
            fl = attr(p, te, c->s_name, f, sizeof f);
            if (fl && folder + fl + 1 < MAX_PATH) {
                sxs_ent *e = &k->e[k->n]; DWORD m = 0, j;
                for (j = 0; j < folder; j++) ((volatile char *)e->path)[m++] = path[j];
                e->path[m] = 0; cat(e->path, &m, f, MAX_PATH);
                m = 0; e->file[0] = 0; cat(e->file, &m, f, sizeof e->file);
                k->n++;
            }
            p = te;
        }
    }
}
static PIC sxs_cache *build(sxs_ctx *c, BYTE *pdb)
{
    BYTE *mr, *imte, **tab; IMAGE_NT_HEADERS32 *nt; const char *fn, *m, *mend, *p; DWORD ml = 0, dl, i;
    sxs_cache *k; char *buf;
    mr = *(BYTE **)(pdb + 0x98);                       /* PDB98.pExeMODREF */
    if (!mr || c->badread(mr, 0x14)) { c->why[0]++; return NULL; }
    tab = *c->ppmte;
    if (!tab || c->badread(tab + *(WORD *)(mr + 0x10), 4)) { c->why[1]++; return NULL; }
    imte = tab[*(WORD *)(mr + 0x10)];                  /* MODREF.mteIndex */
    if (!imte || c->badread(imte, 0x30)) { c->why[2]++; return NULL; }
    nt = *(IMAGE_NT_HEADERS32 **)(imte + 4);           /* IMTE.pNTHdr */
    fn = *(const char **)(imte + 0x0C);                /* IMTE.pszFileName */
    if (!nt || !fn || c->badread(nt, sizeof(*nt)) || c->badread(fn, 4)) { c->why[3]++; return NULL; }
    if (!(k = (sxs_cache *)c->valloc(NULL, sizeof(sxs_cache) + 0x2000, MEM_COMMIT, PAGE_READWRITE))) { c->why[4]++; return NULL; }
    buf = (char *)(k + 1);
    k->state = 1;
    c->procs++;
    if (nt->OptionalHeader.MajorSubsystemVersion < 5) { c->why[5]++; return k; }   /* Windows 9x program: never touched */
    m = exe_manifest(c, (BYTE *)(ULONG_PTR)nt->OptionalHeader.ImageBase, nt, &ml);
    if (!m) { c->why[6]++; return k; }
    for (dl = 0, i = 0; fn[i]; i++) if (fn[i] == '\\') dl = i + 1;      /* folder with its backslash */
    if (!dl || dl >= MAX_PATH - 70) { c->why[7]++; return k; }
    mend = m + ml; p = m;
    while ((p = find(p, mend, c->s_dep)) != NULL) {
        const char *id = find(p, mend, c->s_ident), *te; char name[64];
        if (!id) break;
        for (te = id; te < mend && *te != '>'; te++) ;
        if (!find(id, te, c->s_pkt) && attr(id, te, c->s_name, name, sizeof name)) {
            DWORD j, ok = 1;
            for (j = 0; name[j]; j++) if (name[j] == '\\' || name[j] == '/' || name[j] == ':') ok = 0;
            if (ok) add_assembly(c, k, fn, dl, name, buf, 0x2000);
        }
        p = te;
    }
    if (k->n) k->state = 2;
    return k;
}
/* stdcall(ctx, name, ext): IsKnownDLL with private-assembly DLLs first */
BOOL WINAPI PIC kxpic_sxs_known(sxs_ctx *c, char *name, const char *ext)
{
    BYTE *pdb; sxs_cache *k; DWORD i, j, nl;
    c->calls++;
    if (!name || !c->ppdbcur || !*c->ppdbcur || !(pdb = **c->ppdbcur)) goto next;
    for (nl = 0; name[nl]; nl++) if (name[nl] == '\\' || name[nl] == ':' || nl > 60) goto next;
    if (ext && !(lc(ext[0]) == 'd' && lc(ext[1]) == 'l' && lc(ext[2]) == 'l' && !ext[3])) goto next;
    k = (sxs_cache *)c->psget(c->ps_slot);
    if (!k) { if (!(k = build(c, pdb))) goto next; c->psset(c->ps_slot, k); }
    if (k->state != 2) goto next;
    for (i = 0; i < k->n; i++) {
        const char *f = k->e[i].file;
        for (j = 0; j < nl && f[j] && lc(f[j]) == lc(name[j]); j++) ;
        if (j < nl) continue;
        if (f[j] && !(f[j] == '.' && lc(f[j + 1]) == 'd' && lc(f[j + 2]) == 'l' && lc(f[j + 3]) == 'l' && !f[j + 4])) continue;
        for (j = 0; k->e[i].path[j]; j++) ((volatile char *)name)[j] = k->e[i].path[j];
        ((volatile char *)name)[j] = 0;
        c->redirects++;
        return TRUE;
    }
next:
    return c->next(name, ext);
}

__attribute__((section(".text$kxpic5"), used, noinline))
void kxpic_sxs_end(void) { }
