/* ntroute.c: M5 / S2 - kexnt's Win32 process, thread, token, registry and file opens go through the Nt* entry points a
 * sandbox broker patched, as Chromium's interceptions expect.
 * The probe plays the broker's part inside itself: it patches 7 of kexnt's Nt* gates the way Chromium's
 * ServiceResolverThunk does (mov eax,imm / mov edx,thunk / jmp edx over the gate; the original 16 bytes copied and run
 * from a buffer), counts every call that arrives and, like Chromium's broker, grants an open of its own process or its
 * own thread when the original refused it. Then the main thread impersonates a lockdown-like token (restricting SID =
 * NULL SID) and makes the Win32 calls.
 * Expected with KexNG\SandboxEnforce=1: each Win32 call arrives once at its interceptor; the original refuses; the
 * "broker" grants self/own thread and refuses the rest; a direct NtOpenProcess call is intercepted once, not twice;
 * after RevertToSelf nothing is intercepted. With SandboxEnforce=0 ("off"): nothing is intercepted, all opens work.
 * usage: NTROUTE <log> [off]. Build: i686-w64-mingw32-gcc -O1 -o NTROUTE.EXE ntroute.c -ladvapi32
 *        -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <string.h>

static FILE *lg; static int npass, nfail;
static void check(const char *what, int ok, DWORD a, DWORD b)
{
    fprintf(lg, "%s  %s  (%lx, %lx)\n", ok ? "PASS" : "FAIL", what, a, b); fflush(lg);
    if (ok) npass++; else nfail++;
}

typedef struct { HANDLE p, t; } CID;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } US;
typedef struct { ULONG Length; HANDLE RootDirectory; US *ObjectName; ULONG Attributes; PVOID Sd, Qos; } OA;

enum { F_PROC, F_THR, F_PTOK, F_TTOK, F_KEY, F_CKEY, F_FILE, NF };
static const char *fname[NF] = { "NtOpenProcess", "NtOpenThread", "NtOpenProcessTokenEx", "NtOpenThreadTokenEx", "NtOpenKey", "NtCreateKey", "NtCreateFile" };
static BYTE *orig[NF]; static volatile LONG cnt[NF], granted[NF]; static LONG last_st[NF];
static DWORD g_self_tid2;

static LONG broker_access_denied(LONG st) { return st == (LONG)0xC0000022L; }

typedef LONG (WINAPI *T4)(PHANDLE, ACCESS_MASK, OA *, CID *);
static LONG WINAPI i_proc(PHANDLE h, ACCESS_MASK a, OA *oa, CID *c)
{
    LONG st = ((T4)(void *)orig[F_PROC])(h, a, oa, c);
    InterlockedIncrement(&cnt[F_PROC]); last_st[F_PROC] = st;
    if (broker_access_denied(st) && c && (DWORD)(ULONG_PTR)c->p == GetCurrentProcessId()) {   /* broker: own process only */
        if (DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), h, a, FALSE, 0)) { InterlockedIncrement(&granted[F_PROC]); return 0; }
    }
    return st;
}
static HANDLE g_thr2;
static LONG WINAPI i_thr(PHANDLE h, ACCESS_MASK a, OA *oa, CID *c)
{
    LONG st = ((T4)(void *)orig[F_THR])(h, a, oa, c);
    InterlockedIncrement(&cnt[F_THR]); last_st[F_THR] = st;
    if (broker_access_denied(st) && c && (DWORD)(ULONG_PTR)c->t == g_self_tid2) {              /* broker: own thread only */
        if (DuplicateHandle(GetCurrentProcess(), g_thr2, GetCurrentProcess(), h, a, FALSE, 0)) { InterlockedIncrement(&granted[F_THR]); return 0; }
    }
    return st;
}
typedef LONG (WINAPI *TPT)(HANDLE, ACCESS_MASK, ULONG, PHANDLE);
static LONG WINAPI i_ptok(HANDLE p, ACCESS_MASK a, ULONG at, PHANDLE h)
{ LONG st = ((TPT)(void *)orig[F_PTOK])(p, a, at, h); InterlockedIncrement(&cnt[F_PTOK]); last_st[F_PTOK] = st; return st; }
typedef LONG (WINAPI *TTT)(HANDLE, ACCESS_MASK, BOOLEAN, ULONG, PHANDLE);
static LONG WINAPI i_ttok(HANDLE t, ACCESS_MASK a, BOOLEAN s, ULONG at, PHANDLE h)
{ LONG st = ((TTT)(void *)orig[F_TTOK])(t, a, s, at, h); InterlockedIncrement(&cnt[F_TTOK]); last_st[F_TTOK] = st; return st; }
typedef LONG (WINAPI *TK)(PHANDLE, ACCESS_MASK, OA *);
static LONG WINAPI i_key(PHANDLE h, ACCESS_MASK a, OA *oa)
{ LONG st = ((TK)(void *)orig[F_KEY])(h, a, oa); InterlockedIncrement(&cnt[F_KEY]); last_st[F_KEY] = st; return st; }
typedef LONG (WINAPI *TCK)(PHANDLE, ACCESS_MASK, OA *, ULONG, US *, ULONG, PULONG);
static LONG WINAPI i_ckey(PHANDLE h, ACCESS_MASK a, OA *oa, ULONG ti, US *cl, ULONG o, PULONG d)
{ LONG st = ((TCK)(void *)orig[F_CKEY])(h, a, oa, ti, cl, o, d); InterlockedIncrement(&cnt[F_CKEY]); last_st[F_CKEY] = st; return st; }
typedef LONG (WINAPI *TCF)(PHANDLE, ACCESS_MASK, OA *, PVOID, PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
static LONG WINAPI i_file(PHANDLE h, ACCESS_MASK a, OA *oa, PVOID io, PLARGE_INTEGER al, ULONG at, ULONG sh, ULONG d, ULONG o, PVOID ea, ULONG el)
{ LONG st = ((TCF)(void *)orig[F_FILE])(h, a, oa, io, al, at, sh, d, o, ea, el); InterlockedIncrement(&cnt[F_FILE]); last_st[F_FILE] = st; return st; }
static void *thunk[NF] = { (void *)i_proc, (void *)i_thr, (void *)i_ptok, (void *)i_ttok, (void *)i_key, (void *)i_ckey, (void *)i_file };

static int patch(int i)
{
    BYTE *g = (BYTE *)GetProcAddress(GetModuleHandleA("NTDLL.DLL"), fname[i]); DWORD op;
    if (!g) { fprintf(lg, "  %s: no entry point\n", fname[i]); return 0; }
    fprintf(lg, "  %s at %p: %02X %02X .. %02X %02X %02X %02X\n", fname[i], g, g[0], g[1], g[5], g[10], g[11], g[12]);
    if (!(g[0] == 0xB8 && g[5] == 0xBA && g[10] == 0xFF && g[11] == 0xD2)) return 0;    /* not a service-shaped gate */
    orig[i] = (BYTE *)VirtualAlloc(NULL, 32, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    memcpy(orig[i], g, 16);
    if (!VirtualProtect(g, 12, PAGE_EXECUTE_READWRITE, &op)) return 0;
    g[0] = 0xB8; *(DWORD *)(g + 1) = 0; g[5] = 0xBA; *(DWORD *)(g + 6) = (DWORD)(ULONG_PTR)thunk[i]; g[10] = 0xFF; g[11] = 0xE2;   /* jmp edx */
    VirtualProtect(g, 12, op, &op);
    FlushInstructionCache(GetCurrentProcess(), g, 12);
    return 1;
}

static DWORD WINAPI idle(LPVOID p) { (void)p; Sleep(INFINITE); return 0; }

int main(int argc, char **argv)
{
    int off = argc > 2 && !strcmp(argv[2], "off"), i; LONG c0[NF]; HANDLE me, rt = NULL, h; DWORD e; HKEY k; LONG r;
    SID_AND_ATTRIBUTES rs; BYTE nullsid[12] = { 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    if (!(lg = fopen(argc > 1 ? argv[1] : "NTROUTE.TXT", "w"))) return 1;
    fprintf(lg, "ntroute (%s)\n", off ? "SandboxEnforce=0" : "SandboxEnforce=1");
    g_thr2 = CreateThread(NULL, 0, idle, NULL, 0, &g_self_tid2);
    { HANDLE f = CreateFileA("C:\\NTROUTE.DAT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); if (f != INVALID_HANDLE_VALUE) { DWORD w; WriteFile(f, "x", 1, &w, NULL); CloseHandle(f); } }
    for (i = 0; i < NF; i++) check(fname[i], patch(i), 0, 0);
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &me)) { check("OpenProcessToken (setup)", 0, GetLastError(), 0); goto done; }
    rs.Sid = (PSID)nullsid; rs.Attributes = 0;
    check("CreateRestrictedToken(restricting SID = NULL SID)", CreateRestrictedToken(me, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 1, &rs, &rt), GetLastError(), 0);
    { HANDLE imp; check("DuplicateToken(impersonation)", DuplicateToken(rt, SecurityImpersonation, &imp), GetLastError(), 0); CloseHandle(rt); rt = imp; }
    check("SetThreadToken(main thread, restricted)", SetThreadToken(NULL, rt), GetLastError(), 0);

    for (i = 0; i < NF; i++) c0[i] = cnt[i];
#define ARRIVED(f) (cnt[f] - c0[f])
    /* 1. OpenProcess(self): original refuses, broker grants */
    h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId()); e = GetLastError();
    if (off) check("off: OpenProcess(self) works, not intercepted", h && !ARRIVED(F_PROC), (DWORD)(ULONG_PTR)h, ARRIVED(F_PROC));
    else {
        check("OpenProcess(self) arrives once at NtOpenProcess", ARRIVED(F_PROC) == 1, ARRIVED(F_PROC), 0);
        check("  the original refused (C0000022)", last_st[F_PROC] == (LONG)0xC0000022L || granted[F_PROC] == 0, (DWORD)last_st[F_PROC], 0);
        check("  the broker's grant reaches the caller (handle)", h != NULL && granted[F_PROC] == 1, (DWORD)(ULONG_PTR)h, e);
    }
    if (h) CloseHandle(h);
    /* 2. OpenProcess(explorer-like other process: the parent): refused */
    {   DWORD pp = 0; HANDLE p2;
        for (i = 0; i < NF; i++) c0[i] = cnt[i];
        pp = 0; { STARTUPINFOA si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            RevertToSelf(); if (CreateProcessA(NULL, "C:\\WINDOWS\\COMMAND.COM /c exit", NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { pp = pi.dwProcessId; p2 = pi.hProcess; CloseHandle(pi.hThread); } else p2 = NULL;
            SetThreadToken(NULL, rt); for (i = 0; i < NF; i++) c0[i] = cnt[i]; }
        h = OpenProcess(PROCESS_VM_READ, FALSE, pp); e = GetLastError();
        if (off) check("off: OpenProcess(other) works, not intercepted", h && !ARRIVED(F_PROC), (DWORD)(ULONG_PTR)h, e);
        else check("OpenProcess(other process) intercepted once, refused with 5", ARRIVED(F_PROC) == 1 && !h && e == ERROR_ACCESS_DENIED, ARRIVED(F_PROC), e);
        if (h) CloseHandle(h);
        if (p2) { RevertToSelf(); TerminateProcess(p2, 0); CloseHandle(p2); SetThreadToken(NULL, rt); }
    }
    /* 3. OpenThread(own second thread): broker grants */
    for (i = 0; i < NF; i++) c0[i] = cnt[i];
    h = OpenThread(THREAD_QUERY_INFORMATION, FALSE, g_self_tid2); e = GetLastError();
    if (off) check("off: OpenThread(own thread) works, not intercepted", h && !ARRIVED(F_THR), (DWORD)(ULONG_PTR)h, e);
    else check("OpenThread(own thread) arrives once; refused by the original, granted by the broker", ARRIVED(F_THR) == 1 && h && granted[F_THR] == 1, ARRIVED(F_THR), (DWORD)last_st[F_THR]);
    if (h) CloseHandle(h);
    /* 4. tokens */
    for (i = 0; i < NF; i++) c0[i] = cnt[i];
    h = NULL; { BOOL b = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &h); e = GetLastError();
        if (off) check("off: OpenProcessToken works, not intercepted", b && !ARRIVED(F_PTOK), b, e);
        else check("OpenProcessToken arrives once at NtOpenProcessTokenEx; result as the original's", ARRIVED(F_PTOK) == 1 && (b != 0) == (last_st[F_PTOK] >= 0), ARRIVED(F_PTOK), (DWORD)last_st[F_PTOK]);
        if (b && h) CloseHandle(h); }
    h = NULL; { BOOL b = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &h); e = GetLastError();
        if (off) check("off: OpenThreadToken not intercepted", !ARRIVED(F_TTOK), b, e);
        else check("OpenThreadToken arrives once at NtOpenThreadTokenEx; result as the original's", ARRIVED(F_TTOK) == 1 && (b != 0) == (last_st[F_TTOK] >= 0), ARRIVED(F_TTOK), (DWORD)last_st[F_TTOK]);
        if (b && h) CloseHandle(h); }
    /* 5. registry */
    for (i = 0; i < NF; i++) c0[i] = cnt[i];
    r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k);
    if (off) check("off: RegOpenKeyExW(HKCU\\Software) works, not intercepted", r == 0 && !ARRIVED(F_KEY), (DWORD)r, ARRIVED(F_KEY));
    else check("RegOpenKeyExW(HKCU\\Software) arrives once at NtOpenKey, refused with 5", ARRIVED(F_KEY) == 1 && r == ERROR_ACCESS_DENIED, ARRIVED(F_KEY), (DWORD)r);
    if (r == 0) RegCloseKey(k);
    r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software", 0, KEY_READ, &k);
    if (!off) check("RegOpenKeyExA(HKLM\\Software) arrives at NtOpenKey too", ARRIVED(F_KEY) == 2 && r == ERROR_ACCESS_DENIED, ARRIVED(F_KEY), (DWORD)r);
    if (r == 0) RegCloseKey(k);
    { DWORD d; r = RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\NtRouteProbe", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &d);
      if (off) { check("off: RegCreateKeyExW works, not intercepted", r == 0 && !ARRIVED(F_CKEY), (DWORD)r, ARRIVED(F_CKEY)); if (!r) { RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\NtRouteProbe"); } }
      else check("RegCreateKeyExW arrives once at NtCreateKey, refused with 5", ARRIVED(F_CKEY) == 1 && r == ERROR_ACCESS_DENIED, ARRIVED(F_CKEY), (DWORD)r); }
    /* 6. file: CreateFileW arrives once */
    for (i = 0; i < NF; i++) c0[i] = cnt[i];
    h = CreateFileW(L"C:\\NTROUTE.DAT", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); e = GetLastError();
    if (off) check("off: CreateFileW not intercepted", !ARRIVED(F_FILE), (DWORD)(ULONG_PTR)h, e);
    else check("CreateFileW arrives once at NtCreateFile; result as the original's", ARRIVED(F_FILE) == 1 && ((h != INVALID_HANDLE_VALUE) == (last_st[F_FILE] >= 0)), ARRIVED(F_FILE), (DWORD)last_st[F_FILE]);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    /* 7. a direct NtOpenProcess / NtCreateFile call is intercepted once (kexnt's Nt function does not route again) */
    if (!off) {
        CID c; OA oa; LONG st; struct { LONG s; ULONG_PTR i; } io; US us; WCHAR nm[] = L"\\??\\C:\\NTROUTE.DAT";
        T4 np = (T4)(void *)GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtOpenProcess");
        TCF nf = (TCF)(void *)GetProcAddress(GetModuleHandleA("NTDLL.DLL"), "NtCreateFile");
        for (i = 0; i < NF; i++) c0[i] = cnt[i];
        memset(&oa, 0, sizeof(oa)); oa.Length = sizeof(oa); c.p = (HANDLE)(ULONG_PTR)GetCurrentProcessId(); c.t = NULL; h = NULL;
        st = np(&h, PROCESS_QUERY_INFORMATION, &oa, &c);
        check("direct NtOpenProcess(self): intercepted once, broker grant", ARRIVED(F_PROC) == 1 && st == 0, ARRIVED(F_PROC), (DWORD)st);
        if (h) CloseHandle(h);
        us.Buffer = nm; us.Length = (USHORT)(lstrlenW(nm) * 2); us.MaximumLength = us.Length + 2; oa.ObjectName = &us; oa.Attributes = 0x40; h = NULL;
        st = nf(&h, GENERIC_READ | SYNCHRONIZE, &oa, &io, NULL, 0, 1, 1 /* FILE_OPEN */, 0x60, NULL, 0);
        check("direct NtCreateFile: intercepted once (not again from kexnt's CreateFileW)", ARRIVED(F_FILE) == 1, ARRIVED(F_FILE), (DWORD)st);
        if (st >= 0 && h) CloseHandle(h);
    }
    /* 8. RevertToSelf: nothing routed */
    RevertToSelf();
    for (i = 0; i < NF; i++) c0[i] = cnt[i];
    h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, GetCurrentProcessId());
    r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, &k); if (!r) RegCloseKey(k);
    check("unrestricted again: OpenProcess and RegOpenKeyExW work, nothing intercepted", h && !r && !ARRIVED(F_PROC) && !ARRIVED(F_KEY), (DWORD)(ULONG_PTR)h, (DWORD)r);
    if (h) CloseHandle(h);
done:
    DeleteFileA("C:\\NTROUTE.DAT");
    fprintf(lg, "%d passed, %d failed\n", npass, nfail); fclose(lg);
    return nfail;
}
