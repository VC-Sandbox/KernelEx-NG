/*
 * imgsec_ext.c - image sections (CreateFileMapping with SEC_IMAGE) for modern programs on Windows 98 (build 132).
 *
 * NT: CreateFileMapping(file, PAGE_READONLY | SEC_IMAGE) makes an IMAGE section - a view has the PE headers at 0 and
 * every section at its RVA, exactly as the loader would lay the file out; a file that is not a valid PE image is
 * refused (ERROR_BAD_EXE_FORMAT). Windows 98 accepts the flag and makes an ordinary FLAT mapping (section data at its
 * file offset). Measured with probes/secimg.c on ISymWrapper.dll: "data at RVA differs from the section's file bytes
 * -> FLAT layout". The .NET 4 runtime reads assemblies through such views; with the flat layout it found no manifest:
 * the .NET Framework 4.0 setup's InstallAssembly custom action got IAssemblyCache->InstallAssembly() = 0x80131018
 * (COR_E_ASSEMBLYEXPECTED) for the first assembly and the install ended with 1603.
 *
 * Here: such a mapping is remembered with its file's path; a view of it is built in private memory - headers and the
 * raw data of each section at its RVA, the rest zero, 64 KB aligned like an NT view; read-only unless a writable or
 * copy view was asked for. No relocations are applied (NT XP does not relocate a data view of an image section
 * either). Unmap frees it, CloseHandle of the mapping forgets it. Only programs that go through kexnt (modern ones).
 */
#include "kexnt_common.h"

void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
BOOL kex_fpath_get(HANDLE h, char *buf, DWORD cb);       /* fpath_ext.c */

/* build 215: lists without a limit. The tables held 64 mappings and 128 views. Windows Installer keeps every .NET assembly of a package
 * open until the end, each with one image mapping and two views: with .NET 3.5 installed, Office 2010's setup failed at its
 * 65th assembly - that one got Windows 98's flat view, .NET refused the file, and setup said "Error 1304. Error writing to file:
 * Microsoft.BusinessData.dll" (which file came 65th differed; then 2350, 1334). Measured with KexNG\\FileTrace. */
typedef struct IMGSEC { struct IMGSEC *next; HANDLE sec; void *obj; DWORD size; char path[MAX_PATH]; } IMGSEC;   /* obj: the mapping itself - handle values are reused */
void *kex_handle_obj(HANDLE h);                          /* procspawn_ext.c */
void kex_imgsec_forget(HANDLE sec);
typedef struct IMGVIEW { struct IMGVIEW *next; void *view; DWORD size, hdr; HANDLE file; BOOL rw; int nsec; IMAGE_SECTION_HEADER *sec; } IMGVIEW;   /* file: a view filled on demand */
static IMGSEC *g_img;
static IMGVIEW *g_imgv;
static volatile LONG g_lock;
static void lk(void) { while (InterlockedExchange((LONG *)&g_lock, 1)) Sleep(0); }
static void ulk(void) { InterlockedExchange((LONG *)&g_lock, 0); }

/* headers of a PE file through a handle; TRUE and SizeOfImage if it is an image the loader would accept */
static BOOL pe_size(HANDLE f, DWORD *size)
{
    BYTE h[0x400]; DWORD got = 0; LONG hi = 0; DWORD pos = SetFilePointer(f, 0, &hi, FILE_CURRENT);
    IMAGE_NT_HEADERS32 *nt; BOOL ok = FALSE;
    if (SetFilePointer(f, 0, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) return FALSE;
    if (ReadFile(f, h, sizeof(h), &got, NULL) && got >= 0x100 && ((IMAGE_DOS_HEADER *)h)->e_magic == IMAGE_DOS_SIGNATURE &&
        (DWORD)((IMAGE_DOS_HEADER *)h)->e_lfanew <= got - sizeof(IMAGE_NT_HEADERS32)) {
        nt = (IMAGE_NT_HEADERS32 *)(h + ((IMAGE_DOS_HEADER *)h)->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
            nt->OptionalHeader.SizeOfImage && nt->OptionalHeader.SizeOfImage < 0x40000000UL) { *size = nt->OptionalHeader.SizeOfImage; ok = TRUE; }
    }
    SetFilePointer(f, (LONG)pos, &hi, FILE_BEGIN);
    return ok;
}

/* called by kex_CreateFileMappingA for a successful mapping: 0 = not ours, 1 = remembered, -1 = refuse (not an image) */
int kex_imgsec_created(HANDLE sec, HANDLE file, DWORD protect)
{
    DWORD size; char path[MAX_PATH]; IMGSEC *m;
    kex_imgsec_forget(sec);                                      /* an older mapping with this handle value, closed behind kexnt's back */
    if (!(protect & SEC_IMAGE) || !file || file == INVALID_HANDLE_VALUE) return 0;
    if (!pe_size(file, &size)) return -1;
    if (!kex_fpath_get(file, path, MAX_PATH)) return 0;          /* cannot reopen it: leave Windows' flat mapping */
    if (!(m = (IMGSEC *)HeapAlloc(GetProcessHeap(), 0, sizeof(*m)))) return 0;
    m->sec = sec; m->obj = kex_handle_obj(sec); m->size = size; lstrcpynA(m->path, path, MAX_PATH);
    lk(); m->next = g_img; g_img = m; ulk();
    {   static LONG n; if (InterlockedIncrement(&n) <= 20) kex_crashnote("SEC_IMAGE mapping: views will get the image layout (mapping, SizeOfImage, -, -)", (DWORD)(ULONG_PTR)sec, size, 0, 0); }
    return 1;
}

/* build 170 (W5): in pieces of at most 1 MB. One ReadFile of chrome.dll's 235 MB .text left a 235 MB reservation in
 * Windows 98's shared arena that stayed after the read, the unmap and the close (probes/preread.c: arena free
 * 940 -> 704 MB; Chromium pre-reads chrome.dll this way at every browser start) - with SoftGPU's display blocks
 * that was a quarter of what Chrome has for its shared memory. KexNG\\ImgSecChunk=0 = one read (A/B). */
static BOOL chunked(void)
{
    static LONG on = -1;
    if (on < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "ImgSecChunk", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        on = v != 0;
    }
    return on != 0;
}
static BOOL rd(HANDLE f, DWORD off, void *b, DWORD n)
{
    DWORD got = 0, piece;
    if (!n) return TRUE;
    if (SetFilePointer(f, (LONG)off, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER) return FALSE;
    if (!chunked()) return ReadFile(f, b, n, &got, NULL) && got == n;
    while (n) {
        piece = n < 0x100000 ? n : 0x100000;
        if (!ReadFile(f, b, piece, &got, NULL) || got != piece) return FALSE;
        b = (BYTE *)b + piece; n -= piece;
    }
    return TRUE;
}

/* build 216: large images are filled when they are touched, 64 KB at a time. Chromium, Chrome and Edge map their main DLL (270 MB) this
 * way at the start of EVERY process, call PrefetchVirtualMemory on the view and unmap it (base::PreReadFile). Filled at once
 * that meant 270 MB of memory and 270 MB of disk reads per process, ten times at a browser start: slow, and it froze Windows 98
 * (memory snapshot 2026-12-23: eight processes in this ReadFile; the one holding the VMM's critical section ran the others'
 * disk events on top of its own wait, seven deep, and waited for ever). As on NT now: the view costs address space until it
 * is read. A block nobody has read yet is not there for ring 0 (a file write straight from the view): only for images of
 * LAZY_MIN and more; .NET's and installers' views stay as they were. KexNG\\ImgSecLazy=0: all at once, as before. */
#define LAZY_MIN 0x2000000UL                 /* 32 MB */
#define LAZY_BLK 0x10000UL
PVOID KEXAPI kex_AddVectoredExceptionHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER fn);
static BOOL lazy_on(void)
{
    static LONG on = -1;
    if (on < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "ImgSecLazy", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        on = v != 0;
    }
    return on != 0;
}
static CRITICAL_SECTION g_fill;
static LONG CALLBACK lazy_fault(PEXCEPTION_POINTERS ep)
{
    PEXCEPTION_RECORD r = ep->ExceptionRecord; BYTE *a, *blk, *t; IMGVIEW *w, c; MEMORY_BASIC_INFORMATION mi; DWORD off, n, i, le, old; int pr; BOOL ok = TRUE;
    if (r->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || r->NumberParameters < 2 || !g_imgv) return EXCEPTION_CONTINUE_SEARCH;
    a = (BYTE *)(ULONG_PTR)r->ExceptionInformation[1];
    lk();
    for (w = g_imgv; w; w = w->next) if (w->file && a >= (BYTE *)w->view && a < (BYTE *)w->view + w->size) { c = *w; break; }
    ulk();
    if (!w || (r->ExceptionInformation[0] && !c.rw)) return EXCEPTION_CONTINUE_SEARCH;      /* a write to a read-only view: the program's */
    le = GetLastError();
    EnterCriticalSection(&g_fill);
    if (!VirtualQuery(a, &mi, sizeof(mi)) || mi.State != MEM_COMMIT) {
        off = (DWORD)(a - (BYTE *)c.view) & ~(LAZY_BLK - 1); blk = (BYTE *)c.view + off;
        n = c.size - off < LAZY_BLK ? c.size - off : LAZY_BLK;
        t = (BYTE *)VirtualAlloc(NULL, LAZY_BLK, MEM_COMMIT, PAGE_READWRITE);
        ok = t != NULL && (off || rd(c.file, 0, t, c.hdr));          /* the first block: the headers too */
        for (i = 0; ok && i < (DWORD)c.nsec; i++) {
            DWORD raw = c.sec[i].SizeOfRawData, va = c.sec[i].VirtualAddress, vs = c.sec[i].Misc.VirtualSize, x, y;
            if (vs && raw > vs) raw = vs;
            if (!raw || !c.sec[i].PointerToRawData || va >= off + n || va + raw <= off) continue;
            x = va > off ? va : off; y = va + raw < off + n ? va + raw : off + n;
            ok = rd(c.file, c.sec[i].PointerToRawData + (x - va), t + (x - off), y - x);
        }
        if (ok) {   /* another thread must not see the new pages before they are filled: one CPU, highest priority for the copy */
            pr = GetThreadPriority(GetCurrentThread()); SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
            ok = VirtualAlloc(blk, n, MEM_COMMIT, PAGE_READWRITE) != NULL;
            if (ok) { CopyMemory(blk, t, n); if (!c.rw) VirtualProtect(blk, n, PAGE_READONLY, &old); }
            SetThreadPriority(GetCurrentThread(), pr);
        }
        if (t) VirtualFree(t, 0, MEM_RELEASE);
    }
    LeaveCriticalSection(&g_fill);
    SetLastError(le);
    return ok ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}

/* MapViewOfFile(Ex) of a remembered image mapping: the view, or NULL (not ours / failed - error set) */
LPVOID kex_imgsec_map(HANDLE sec, DWORD access, DWORD hi, DWORD lo, SIZE_T n, LPVOID base, BOOL *ours)
{
    char path[MAX_PATH]; DWORD size = 0, i, old; IMGSEC *m; IMGVIEW *w; HANDLE f; BYTE *v; IMAGE_NT_HEADERS32 *nt; IMAGE_SECTION_HEADER *s; BOOL ok = TRUE, lazy;
    void *obj;
    *ours = FALSE;
    if (!g_img) return NULL;
    obj = kex_handle_obj(sec);
    lk();
    for (m = g_img; m; m = m->next) if (m->sec == sec && m->obj == obj) { lstrcpyA(path, m->path); size = m->size; break; }
    ulk();
    if (!size) return NULL;
    *ours = TRUE;
    if (hi || lo) { SetLastError(ERROR_INVALID_PARAMETER); return NULL; }       /* NT: image views start at 0 */
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    w = (IMGVIEW *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*w)); lazy = size >= LAZY_MIN && lazy_on();
    v = w ? (BYTE *)VirtualAlloc(base, size, lazy ? MEM_RESERVE : MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) : NULL;
    if (!v) { if (w) HeapFree(GetProcessHeap(), 0, w); DWORD e = GetLastError(); CloseHandle(f); SetLastError(e ? e : ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    {   BYTE h[0x1000]; DWORD hs;
        ok = rd(f, 0, h, sizeof(h) < size ? sizeof(h) : size) || rd(f, 0, h, 0x400);
        nt = (IMAGE_NT_HEADERS32 *)(h + ((IMAGE_DOS_HEADER *)h)->e_lfanew);
        hs = nt->OptionalHeader.SizeOfHeaders; if (hs > size) hs = size;
        if (lazy && !VirtualAlloc(v, hs, MEM_COMMIT, PAGE_READWRITE)) ok = FALSE;
        ok = ok && rd(f, 0, v, hs < GetFileSize(f, NULL) ? hs : GetFileSize(f, NULL));
    }
    nt = (IMAGE_NT_HEADERS32 *)(v + ((IMAGE_DOS_HEADER *)v)->e_lfanew);
    s = IMAGE_FIRST_SECTION(nt);
    if (ok && lazy) {
        static LONG once;
        w->sec = (IMAGE_SECTION_HEADER *)HeapAlloc(GetProcessHeap(), 0, sizeof(*s) * (nt->FileHeader.NumberOfSections + 1));
        if (!w->sec || (nt->OptionalHeader.SectionAlignment < 0x1000)) { ok = FALSE; goto done; }
        CopyMemory(w->sec, s, sizeof(*s) * nt->FileHeader.NumberOfSections); w->nsec = nt->FileHeader.NumberOfSections;
        w->hdr = nt->OptionalHeader.SizeOfHeaders < 0x10000 ? nt->OptionalHeader.SizeOfHeaders : 0x10000;
        w->file = f; w->size = size; w->view = v; w->rw = (access & (FILE_MAP_WRITE | FILE_MAP_COPY)) != 0;
        if (!InterlockedExchange(&once, 1)) { InitializeCriticalSection(&g_fill); kex_AddVectoredExceptionHandler(1, lazy_fault); }
        if (!w->rw) VirtualProtect(v, nt->OptionalHeader.SizeOfHeaders, PAGE_READONLY, &old);
        lk(); w->next = g_imgv; g_imgv = w; ulk();
        return v;
    }
    for (i = 0; ok && i < nt->FileHeader.NumberOfSections; i++) {
        DWORD raw = s[i].SizeOfRawData, va = s[i].VirtualAddress, vs = s[i].Misc.VirtualSize;
        if (vs && raw > vs) raw = vs;
        if (va >= size) continue;
        if (raw > size - va) raw = size - va;
        if (raw && s[i].PointerToRawData) ok = rd(f, s[i].PointerToRawData, v + va, raw);
    }
done:
    CloseHandle(f);
    if (!ok) { if (w->sec) HeapFree(GetProcessHeap(), 0, w->sec); VirtualFree(v, 0, MEM_RELEASE); HeapFree(GetProcessHeap(), 0, w); SetLastError(ERROR_BAD_EXE_FORMAT); return NULL; }
    VirtualProtect(v, size, (access & (FILE_MAP_WRITE | FILE_MAP_COPY)) ? PAGE_READWRITE : PAGE_READONLY, &old);
    w->view = v;
    lk(); w->next = g_imgv; g_imgv = w; ulk();
    (void)n;
    return v;
}

BOOL kex_imgsec_unmap(LPCVOID a)
{
    IMGVIEW **p, *w = NULL;
    if (!a || !g_imgv) return FALSE;
    lk();
    for (p = &g_imgv; *p; p = &(*p)->next) if ((*p)->view == a) { w = *p; *p = w->next; break; }
    ulk();
    if (!w) return FALSE;
    if (w->file) EnterCriticalSection(&g_fill);                  /* no fill of this view is under way */
    VirtualFree(w->view, 0, MEM_RELEASE);
    if (w->file) { CloseHandle(w->file); HeapFree(GetProcessHeap(), 0, w->sec); LeaveCriticalSection(&g_fill); }
    HeapFree(GetProcessHeap(), 0, w);
    return TRUE;
}

void kex_imgsec_forget(HANDLE sec)                       /* sec_ext.c kex_CloseHandle */
{
    IMGSEC **p, *m = NULL; DWORD e;
    if (!sec || !g_img) return;
    lk();
    for (p = &g_img; *p; p = &(*p)->next) if ((*p)->sec == sec) { m = *p; *p = m->next; break; }
    ulk();
    if (m) { e = GetLastError(); HeapFree(GetProcessHeap(), 0, m); SetLastError(e); }
}
