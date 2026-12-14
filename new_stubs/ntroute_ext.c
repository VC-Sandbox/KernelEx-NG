/*
 * ntroute_ext.c - M5 / S2: in a sandboxed process, kexnt's own Win32 entry points go through the NTDLL Nt* entry
 * points a sandbox broker may have patched.
 *
 * Chromium's sandbox (and Firefox's, which is Chromium's) installs "interceptions" in a child it starts: it patches
 * the child's NtCreateFile & co. so that a call the child's token is denied goes to the broker, which may open the
 * object for the child under its policy (Chromium 159 non-official builds: read-only *.pdb next to chrome.exe; Firefox
 * content processes: profile and font folders). kexnt's Nt* exports have had a shape the broker can patch since
 * build 131 (gen_apitable.py SVC_SHAPED), but kexnt's CreateFileW never went through them - programs call
 * CreateFileW, so the interceptions never saw a call.
 * Now, with KexNG\SandboxEnforce=1, in a process whose thread runs with a restricted token AND whose NtCreateFile
 * entry point has been patched (its bytes no longer kexnt's), a plain disk-file CreateFileW/A (no template, no
 * security descriptor, no FILE_FLAG_BACKUP_SEMANTICS, a drive path) is made as NtCreateFile through that entry
 * point. The broker's interceptor calls the original (kexnt's NtCreateFile, which comes back to CreateFileW with the
 * route flag set) and asks the broker when that is denied. Everything else keeps the direct path.
 */
#include "kexnt_common.h"

int kex_tok_on(void); int kex_tok_active(void);
void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
ULONG KEXAPI kex_RtlNtStatusToDosError(NTSTATUS s);
typedef struct { const char *name; void (*gate)(void); } kexsvc_gate;
extern const int kexsvc_gate_count; extern const kexsvc_gate kexsvc_gates[];   /* kexnt_apitable.c (generated) */

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } K_US;
typedef struct { ULONG Length; HANDLE RootDirectory; K_US *ObjectName; ULONG Attributes; PVOID SecurityDescriptor, SecurityQualityOfService; } K_OA2;
typedef struct { union { LONG Status; PVOID Pointer; } u; ULONG_PTR Information; } K_IOSB2;
typedef LONG (WINAPI *T_NTCF)(PHANDLE, ACCESS_MASK, K_OA2 *, K_IOSB2 *, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

static DWORD g_tls = TLS_OUT_OF_INDEXES;
static volatile LONG g_tls_init;

static BYTE *gate(const char *name)
{
    int i;
    for (i = 0; i < kexsvc_gate_count; i++) if (!lstrcmpA(kexsvc_gates[i].name, name)) return (BYTE *)kexsvc_gates[i].gate;
    return NULL;
}
/* has someone rewritten this gate? kexnt's own form is B8 <index> BA <_kexsvc_dispatch> FF D2 C2 ... */
extern void kexsvc_dispatch(void) __asm__("_kexsvc_dispatch");   /* kexnt_apitable.c */
static int patched(const BYTE *g)
{
    if (!g) return 0;
    return !(g[0] == 0xB8 && g[5] == 0xBA && *(const DWORD *)(g + 6) == (DWORD)(ULONG_PTR)kexsvc_dispatch && g[10] == 0xFF && g[11] == 0xD2);
}
static int in_route(void) { return g_tls != TLS_OUT_OF_INDEXES && TlsGetValue(g_tls) != NULL; }

/* 1 = handled (*out set, last error set) */
int kex_ntroute_createfile(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp, DWORD flags, HANDLE templ, HANDLE *out)
{
    static const ULONG ntdisp[6] = { 0, 2 /* CREATE_NEW: FILE_CREATE */, 5 /* CREATE_ALWAYS: FILE_OVERWRITE_IF */, 1 /* OPEN_EXISTING: FILE_OPEN */,
                                     3 /* OPEN_ALWAYS: FILE_OPEN_IF */, 4 /* TRUNCATE_EXISTING: FILE_OVERWRITE */ };
    WCHAR full[MAX_PATH + 8], *fp; K_US us; K_OA2 oa; K_IOSB2 io; HANDLE h = NULL; LONG st; ULONG opts; DWORD n; BYTE *g;
    int why = 0;
    if (!kex_tok_on() || in_route() || !name) return 0;
    if (templ || (flags & FILE_FLAG_BACKUP_SEMANTICS) || disp < 1 || disp > 5 || (sa && sa->lpSecurityDescriptor)) why = 1;
    else if (!kex_tok_active()) why = 2;
    else if (!(g = gate("NtCreateFile"))) why = 3;
    else if (!patched(g)) why = 4;
    if (why) {
        static LONG c; if (why > 2 && InterlockedIncrement(&c) <= 20) kex_crashnote("sandbox route: CreateFile not routed (reason 1 kind of call / 2 token not restricted / 3 no gate / 4 not patched, flags, disposition, first gate bytes)", (DWORD)why, flags, disp, g ? *(const DWORD *)g : 0);
        return 0;
    }
    lstrcpyW(full, L"\\??\\");
    {   /* Windows 98's GetFullPathNameW is a stub: the ANSI one, as kexnt's CreateFileW itself converts */
        char an[MAX_PATH], af[MAX_PATH], *ap; UINT cp = AreFileApisANSI() ? CP_ACP : CP_OEMCP;
        n = 0; (void)fp;
        if (WideCharToMultiByte(cp, 0, name, -1, an, MAX_PATH, NULL, NULL) && (n = GetFullPathNameA(an, MAX_PATH, af, &ap)) && n < MAX_PATH)
            n = MultiByteToWideChar(cp, 0, af, -1, full + 4, MAX_PATH) ? (DWORD)lstrlenW(full + 4) : 0;
    }
    if (!n || n >= MAX_PATH || full[5] != L':' || full[6] != L'\\') {               /* drive paths only */
        static LONG c; if (InterlockedIncrement(&c) <= 20) { void kex_crashlog_text(const char *s); char t[300];
            lstrcpyA(t, "sandbox route: not a drive path: "); WideCharToMultiByte(CP_ACP, 0, name, -1, t + 33, 260, NULL, NULL); kex_crashlog_text(t); }
        return 0;
    }
    us.Buffer = full; us.Length = (USHORT)(lstrlenW(full) * 2); us.MaximumLength = us.Length + 2;
    memset(&oa, 0, sizeof(oa)); oa.Length = sizeof(oa); oa.ObjectName = &us; oa.Attributes = 0x40 /* OBJ_CASE_INSENSITIVE */;
    if (sa && sa->bInheritHandle) oa.Attributes |= 0x2;
    opts = 0x40 /* FILE_NON_DIRECTORY_FILE */;
    if (!(flags & FILE_FLAG_OVERLAPPED)) opts |= 0x20;                               /* FILE_SYNCHRONOUS_IO_NONALERT */
    if (flags & FILE_FLAG_WRITE_THROUGH) opts |= 0x2;
    if (flags & FILE_FLAG_SEQUENTIAL_SCAN) opts |= 0x4;
    if (flags & FILE_FLAG_RANDOM_ACCESS) opts |= 0x800;
    if (flags & FILE_FLAG_DELETE_ON_CLOSE) opts |= 0x1000;
    if (InterlockedCompareExchange(&g_tls_init, 1, 0) == 0) g_tls = TlsAlloc();
    if (g_tls == TLS_OUT_OF_INDEXES) return 0;
    memset(&io, 0, sizeof(io));
    TlsSetValue(g_tls, (LPVOID)1);
    st = ((T_NTCF)(void *)g)(&h, access | SYNCHRONIZE | FILE_READ_ATTRIBUTES, &oa, &io, NULL, flags & 0x7FA7, share, ntdisp[disp], opts, NULL, 0);
    TlsSetValue(g_tls, NULL);
    {   static LONG c; if (InterlockedIncrement(&c) <= 30) kex_crashnote("--- sandbox: CreateFile made through the patched NtCreateFile (status, handle, disposition, access)", (DWORD)st, (DWORD)(ULONG_PTR)h, disp, access); }
    if (st < 0 && st != (LONG)0xC0000022L) {
        static LONG c; if (InterlockedIncrement(&c) <= 30) { void kex_crashlog_text(const char *s); char t[320];
            lstrcpyA(t, "    failed: "); WideCharToMultiByte(CP_ACP, 0, full, -1, t + 12, 300, NULL, NULL); kex_crashlog_text(t); }
    }
    if (st < 0) { *out = INVALID_HANDLE_VALUE; SetLastError(kex_RtlNtStatusToDosError(st)); return 1; }
    *out = h;
    SetLastError((disp == CREATE_ALWAYS || disp == OPEN_ALWAYS) && io.Information == 1 /* FILE_OPENED */ ? ERROR_ALREADY_EXISTS : 0);
    return 1;
}

/* GetFileAttributesW / GetFileAttributesExW (link_ext.c): through the patched NtQueryAttributesFile /
 * NtQueryFullAttributesFile. 1 = handled; *ok and the result are set (last error set). */
typedef LONG (WINAPI *T_NTQA)(K_OA2 *, PVOID);
static int attr_route(LPCWSTR name, const char *fn, BYTE *buf)
{
    WCHAR full[MAX_PATH + 8]; K_US us; K_OA2 oa; BYTE *g; LONG st; DWORD n = 0;
    if (!kex_tok_on() || in_route() || !name || !kex_tok_active() || !patched(g = gate(fn))) return 0;
    lstrcpyW(full, L"\\??\\");
    {   char an[MAX_PATH], af[MAX_PATH], *ap; UINT cp = AreFileApisANSI() ? CP_ACP : CP_OEMCP;
        if (WideCharToMultiByte(cp, 0, name, -1, an, MAX_PATH, NULL, NULL) && (n = GetFullPathNameA(an, MAX_PATH, af, &ap)) && n < MAX_PATH)
            n = MultiByteToWideChar(cp, 0, af, -1, full + 4, MAX_PATH) ? (DWORD)lstrlenW(full + 4) : 0; }
    if (!n || full[5] != L':' || full[6] != L'\\') return 0;
    us.Buffer = full; us.Length = (USHORT)(lstrlenW(full) * 2); us.MaximumLength = us.Length + 2;
    memset(&oa, 0, sizeof(oa)); oa.Length = sizeof(oa); oa.ObjectName = &us; oa.Attributes = 0x40;
    if (InterlockedCompareExchange(&g_tls_init, 1, 0) == 0) g_tls = TlsAlloc();
    if (g_tls == TLS_OUT_OF_INDEXES) return 0;
    TlsSetValue(g_tls, (LPVOID)1);
    st = ((T_NTQA)(void *)g)(&oa, buf);
    TlsSetValue(g_tls, NULL);
    {   static LONG c; if (InterlockedIncrement(&c) <= 20) kex_crashnote("--- sandbox: file attributes queried through the patched Nt entry point (status, full 1 / basic 0, -, -)", (DWORD)st, fn[7] == 'F', 0, 0); }
    if (st < 0) { SetLastError(kex_RtlNtStatusToDosError(st)); return -1; }
    SetLastError(0);
    return 1;
}
static void ft(FILETIME *t, const BYTE *b) { memcpy(t, b, 8); }
int kex_ntroute_attrs(LPCWSTR name, DWORD *attrs)
{
    BYTE b[40]; int r = attr_route(name, "NtQueryAttributesFile", b);
    if (!r) return 0;
    *attrs = r > 0 ? *(DWORD *)(b + 32) : 0xFFFFFFFF;
    return 1;
}
int kex_ntroute_attrs_ex(LPCWSTR name, WIN32_FILE_ATTRIBUTE_DATA *d, BOOL *ok)
{
    BYTE b[56]; int r = attr_route(name, "NtQueryFullAttributesFile", b);
    if (!r) return 0;
    *ok = r > 0;
    if (r > 0 && d) {
        ft(&d->ftCreationTime, b); ft(&d->ftLastAccessTime, b + 8); ft(&d->ftLastWriteTime, b + 16);
        d->nFileSizeLow = *(DWORD *)(b + 40); d->nFileSizeHigh = *(DWORD *)(b + 44); d->dwFileAttributes = *(DWORD *)(b + 48);
    }
    return 1;
}
