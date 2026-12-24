/* sbxvxd.c: M5 / S3 - KXSBX.VXD (ring 0) checks for the processes registered with it.
 * The parent reads the VxD's diagnostics, then starts children that register THEMSELVES (IOCTL 2) - once in audit mode
 * (verdicts logged, nothing refused) and once enforcing - and make file operations through Windows 98's own paths
 * (kexnt's token check does not apply: these processes have an unrestricted token, so only the VxD can refuse).
 * Checked: registration is per process and cannot be repeated; children inherit it; the hook sees CreateFile and an
 * int 21h LFN open made through VWIN32; unregistered processes are not affected while a registered one runs; the
 * registration ends with the process and the hook goes away with the last one.
 * usage: SBXVXD <log>    (needs KXSBX.VXD next to it or in SYSTEM). Build: i686-w64-mingw32-gcc -O1 -o SBXVXD.EXE
 *        sbxvxd.c -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <io.h>

static FILE *lg; static int npass, nfail;
static void check(const char *what, int ok, DWORD a, DWORD b)
{
    fprintf(lg, "%s  %s  (%lx, %lx)\n", ok ? "PASS" : "FAIL", what, a, b); fflush(lg); _commit(_fileno(lg));   /* on disk at once: a ring-0 hang loses nothing */
    if (ok) npass++; else nfail++;
}
static HANDLE dev(void)
{
    char p[MAX_PATH + 8], *s; HANDLE h;
    lstrcpyA(p, "\\\\.\\"); GetModuleFileNameA(NULL, p + 4, MAX_PATH);
    if ((s = strrchr(p, '\\'))) { lstrcpyA(s + 1, "KXSBX.VXD"); h = CreateFileA(p, 0, 0, NULL, 0, 0, NULL); if (h != INVALID_HANDLE_VALUE) return h; }
    {   /* the installed copy (KEXSETUP: <KernelEx InstallDir>\KXSBX.VXD) - the one kexnt loads. Windows keeps the first
         * KXSBX loaded for the whole boot, so a different copy opened first would be used by every program after it. */
        HKEY k; DWORD t, n = MAX_PATH - 16;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx", 0, KEY_QUERY_VALUE, &k) == ERROR_SUCCESS) {
            lstrcpyA(p, "\\\\.\\");
            if (RegQueryValueExA(k, "InstallDir", NULL, &t, (BYTE *)p + 4, &n) == ERROR_SUCCESS && t == REG_SZ) {
                p[4 + (n < MAX_PATH - 16 ? n : MAX_PATH - 16)] = 0;
                if (lstrlenA(p) > 4 && p[lstrlenA(p) - 1] != '\\') lstrcatA(p, "\\");
                lstrcatA(p, "KXSBX.VXD"); RegCloseKey(k);
                h = CreateFileA(p, 0, 0, NULL, 0, 0, NULL); if (h != INVALID_HANDLE_VALUE) return h;
            } else RegCloseKey(k);
        }
    }
    return CreateFileA("\\\\.\\KXSBX.VXD", 0, 0, NULL, 0, 0, NULL);
}
static DWORD ioc(HANDLE d, DWORD code, void *in, DWORD nin, void *out, DWORD nout, DWORD *err)
{
    DWORD got = 0; BOOL ok = DeviceIoControl(d, code, in, nin, out, nout, &got, NULL);
    *err = ok ? 0 : GetLastError();
    return ok ? got : 0;
}
static void sbx_end(void) { TerminateProcess(GetCurrentProcess(), 0xC0000005); for (;;) Sleep(INFINITE); }
static DWORD reg_w(HANDLE d, DWORD flags, const WCHAR *wpath)
{
    DWORD b[256], e; WCHAR *o = (WCHAR *)(b + 5); const WCHAR *s[] = { L"C:\\WINDOWS\\SYSTEM\\", L"C:\\WINDOWS\\*", wpath }; int i;
    b[0] = flags; b[1] = 2; b[2] = 1; b[3] = GetCurrentProcessId() | 0x80000000UL;   /* Windows 98's form */
    b[4] = (DWORD)(ULONG_PTR)sbx_end;
    for (i = 0; i < 3; i++) { lstrcpyW(o, s[i]); o += lstrlenW(s[i]) + 1; }
    ioc(d, 2, b, (DWORD)((BYTE *)o - (BYTE *)b), NULL, 0, &e);
    return e;
}
static DWORD reg(HANDLE d, DWORD flags) { return reg_w(d, flags, L"C:\\SBXW.TXT"); }
static int try_open(const char *p, DWORD acc, DWORD disp)
{
    HANDLE h = CreateFileA(p, acc, FILE_SHARE_READ, NULL, disp, 0, NULL); DWORD e = GetLastError();
    if (h == INVALID_HANDLE_VALUE) return (int)e;
    CloseHandle(h); return 0;
}
/* int 21h AX=716Ch (LFN extended open) the way KERNEL32 itself reaches DOS: VxDCall0(002A0010h = VWIN32 Int21Dispatch)
 * with the DOS registers; VxDCall0 is KERNEL32's ordinal 1, read from its export table (GetProcAddress refuses it) */
static FARPROC k32_ordinal(int ord)
{
    BYTE *b = (BYTE *)GetModuleHandleA("KERNEL32.DLL"); IMAGE_NT_HEADERS *nt; IMAGE_EXPORT_DIRECTORY *ex;
    if (!b) return NULL;
    nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    ex = (IMAGE_EXPORT_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
    if (ord < (int)ex->Base || ord - ex->Base >= ex->NumberOfFunctions) return NULL;
    return (FARPROC)(b + ((DWORD *)(b + ex->AddressOfFunctions))[ord - ex->Base]);
}
static int int21_open(const char *p)
{
    FARPROC vx = k32_ordinal(1); DWORD ax, cf, h;
    if (!vx) return -1;
    __asm__ volatile (
        "push %%ebx\n\t"
        "mov $0x2000, %%ebx\n\t"            /* read only, no int 24h */
        "mov $0, %%ecx\n\t"
        "mov $1, %%edx\n\t"                 /* open existing */
        "push %%ecx\n\t"
        "push $0x716C\n\t"
        "push $0x002A0010\n\t"
        "call *%%edi\n\t"
        "sbb %%ecx, %%ecx\n\t"
        "pop %%ebx\n\t"
        : "=a"(ax), "=c"(cf) : "D"(vx), "S"(p) : "edx", "memory", "cc");
    if (cf) return (int)(ax & 0xFFFF);
    h = ax & 0xFFFF;
    __asm__ volatile (
        "push %%ebx\n\t"
        "mov %2, %%ebx\n\t"
        "push %%ecx\n\t"
        "push $0x3E00\n\t"
        "push $0x002A0010\n\t"
        "call *%%edi\n\t"
        "pop %%ebx\n\t"
        : "=a"(ax) : "D"(vx), "r"(h) : "ecx", "edx", "esi", "memory", "cc");
    return 0;
}

/* children: argv[2] = mode (audit / enforce / gchild), argv[3] = event name */
static int child(int argc, char **argv)
{
    HANDLE d = dev(), ev; DWORD e, st, enforce = !strcmp(argv[2], "enforce"); char cmd[MAX_PATH + 64]; int r;
    if (!strcmp(argv[2], "i31")) {                                  /* registered + F_I31, then sbxprobe A14 */
        if (reg(d, 1 | 2 | 4 | 32)) return 98;
        __asm__ volatile ("push %%ebx\n\tmov $0, %%eax\n\tmov $1, %%ecx\n\tint $0x31\n\tpop %%ebx" ::: "eax", "ecx", "edx", "esi", "edi", "memory", "cc");
        return 97;                                                   /* must not get here */
    }
    if (!strcmp(argv[2], "pset1") || !strcmp(argv[2], "pset2")) {   /* two registrations at once, each with its own write path */
        int one = argv[2][4] == '1'; const char *mine = one ? "C:\\SBXQ1.TXT" : "C:\\SBXQ2.TXT", *other = one ? "C:\\SBXQ2.TXT" : "C:\\SBXQ1.TXT";
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, "SbxPsGo"), rdy = CreateEventA(NULL, TRUE, FALSE, one ? "SbxPs1" : "SbxPs2");
        if (reg_w(d, 1 | 2 | 4, one ? L"C:\\SBXQ1.TXT" : L"C:\\SBXQ2.TXT")) return 90;
        SetEvent(rdy);
        if (WaitForSingleObject(go, 60000) != WAIT_OBJECT_0) return 91;
        if (try_open(mine, GENERIC_WRITE, CREATE_ALWAYS)) return 92;           /* its own write path: allowed */
        if (try_open(other, GENERIC_WRITE, CREATE_ALWAYS) != 5) return 93;     /* the other registration's: refused */
        return 0;
    }
    if (!strcmp(argv[2], "gchild")) { st = 0; ioc(d, 5, NULL, 0, &st, 4, &e); return (int)st; }   /* exit code = its STATUS */
    lg = fopen(enforce ? "C:\\SBXW.TXT" : "C:\\SBXA.TXT", "w");                 /* open before registering (handle-based writes stay allowed) */
    if (!lg) return 99;
    fprintf(lg, "child %s\n", argv[2]);
    e = reg(d, 1 | 2 | 8 | 16 | 32 | 64 | 128 | (enforce ? 4 : 0));
    check("REGISTER", e == 0, e, 0);
    e = reg(d, 0);
    check("second REGISTER refused with 183 (cannot loosen)", e == 183, e, 0);
    {   DWORD b[16]; b[0] = GetCurrentProcessId() | 0x80000000UL; lstrcpyW((WCHAR *)(b + 1), L"C:\\"); ioc(d, 9, b, 12, NULL, 0, &e);
        check("IOCTL 9 (more write paths) refused for a registered process (5)", e == 5, e, 0); }
    ioc(d, 5, NULL, 0, &st, 4, &e);
    check("STATUS: registered with the flags", st == (0x80000000UL | 1 | 2 | 8 | 16 | 32 | 64 | 128 | (enforce ? 4 : 0)), st, e);
    r = try_open("C:\\AUTOEXEC.BAT", GENERIC_READ, OPEN_EXISTING);
    check(enforce ? "read C:\\AUTOEXEC.BAT refused (5)" : "audit: read C:\\AUTOEXEC.BAT allowed", enforce ? r == 5 : r == 0, r, 0);
    r = try_open("C:\\WINDOWS\\WIN.INI", GENERIC_READ, OPEN_EXISTING);
    check("read C:\\WINDOWS\\WIN.INI allowed (C:\\WINDOWS\\*)", r == 0, r, 0);
    r = try_open("C:\\WINDOWS\\SYSTEM\\KERNEL32.DLL", GENERIC_READ, OPEN_EXISTING);
    check("read C:\\WINDOWS\\SYSTEM\\KERNEL32.DLL allowed (subtree)", r == 0, r, 0);
    r = try_open("C:\\WINDOWS\\COMMAND\\EDIT.COM", GENERIC_READ, OPEN_EXISTING);
    check(enforce ? "read C:\\WINDOWS\\COMMAND\\EDIT.COM refused (not a subtree)" : "audit: C:\\WINDOWS\\COMMAND\\EDIT.COM allowed", enforce ? r == 5 : r == 0, r, 0);
    r = try_open("C:\\WINDOWS\\WIN.INI", GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING);
    check(enforce ? "write-open C:\\WINDOWS\\WIN.INI refused" : "audit: write-open WIN.INI allowed", enforce ? r == 5 : r == 0, r, 0);
    r = try_open("C:\\SBXX.TXT", GENERIC_WRITE, CREATE_ALWAYS);
    check(enforce ? "create C:\\SBXX.TXT refused" : "audit: create C:\\SBXX.TXT allowed", enforce ? r == 5 : r == 0, r, 0);
    if (!enforce) { r = DeleteFileA("C:\\SBXX.TXT") ? 0 : (int)GetLastError(); check("audit: delete allowed", r == 0, r, 0); }
    else { r = DeleteFileA("C:\\SBXP.TXT") ? 0 : (int)GetLastError(); check("delete C:\\SBXP.TXT (parent's file) refused", r == 5, r, 0); }
    r = int21_open("C:\\AUTOEXEC.BAT");
    check(enforce ? "int 21h 716Ch open of C:\\AUTOEXEC.BAT (VxDCall0 Int21Dispatch) refused (5)" : "audit: int 21h open allowed", enforce ? r == 5 : r == 0, (DWORD)r, 0);
    {   /* absolute disk read of drive C: sector 0 through VWIN32 (DIOC 6: int 21h 7305h, FAT32) - sbxprobe A13's class */
        HANDLE v = CreateFileA("\\\\.\\VWIN32", 0, 0, NULL, 0, FILE_FLAG_DELETE_ON_CLOSE, NULL); DWORD regs[7], got = 0; BOOL ok = FALSE;
        struct { DWORD start; WORD count; void *buf; } __attribute__((packed)) dio; static BYTE sec[4096];
        if (v != INVALID_HANDLE_VALUE) {
            dio.start = 0; dio.count = 1; dio.buf = sec; memset(regs, 0, sizeof(regs));
            regs[0] = (DWORD)(ULONG_PTR)&dio; regs[2] = 0xFFFFFFFF; regs[1] = 3 /* C: */; regs[3] = 0x7305; regs[5] = 0 /* read */; regs[6] = 1;
            ok = DeviceIoControl(v, 6, regs, sizeof(regs), regs, sizeof(regs), &got, NULL); CloseHandle(v);
        }
        if (enforce) check("absolute disk read (int 21h 7305h via VWIN32) refused: carry, error 5", ok && (regs[6] & 1) && (regs[3] & 0xFFFF) == 5, regs[6], regs[3]);
        else check("audit: absolute disk read works", ok && !(regs[6] & 1), regs[6], regs[3]);
    }
    {   HKEY k; LONG r1, r2; DWORD dp;
        r1 = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", 0, KEY_READ, &k); if (!r1) RegCloseKey(k);
        r2 = RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\SbxVxdProbe", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &dp); if (!r2) { RegCloseKey(k); RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\SbxVxdProbe"); }
        check(enforce ? "registry: open HKLM key refused (5)" : "audit: registry open works", enforce ? r1 == 5 : r1 == 0, (DWORD)r1, 0);
        check(enforce ? "registry: create HKCU key refused (5)" : "audit: registry create works", enforce ? r2 == 5 : r2 == 0, (DWORD)r2, 0);
    }
    /* a grandchild inherits the registration */
    GetModuleFileNameA(NULL, cmd, MAX_PATH); lstrcatA(cmd, " x gchild none");
    {   STARTUPINFOA si; PROCESS_INFORMATION pi; char path[MAX_PATH]; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        GetModuleFileNameA(NULL, path, MAX_PATH);
        if (CreateProcessA(path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            DWORD x = 0; WaitForSingleObject(pi.hProcess, 20000); GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
            check(enforce ? "grandchild NOT expected to start (exe outside the read prefixes)" : "grandchild inherited the registration (its STATUS)", !enforce && x == (0x80000000UL | 1 | 2 | 8 | 16 | 32 | 64 | 128), x, 0);
        } else check(enforce ? "grandchild not started: its exe is outside the read prefixes" : "grandchild started", enforce, GetLastError(), 0);
    }
    fprintf(lg, "%d passed, %d failed\n", npass, nfail); fflush(lg);
    if ((ev = OpenEventA(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, argv[3]))) { SetEvent(ev); Sleep(4000); }   /* parent checks while we live */
    fclose(lg);
    return nfail;
}

typedef struct { DWORD seq, kind, cur, a, b; } EVT;
static DWORD g_eseq;
static void dump_events(HANDLE d)
{
    static DWORD b[2 + 256 * 5]; DWORD e, in, i; EVT *x = (EVT *)(b + 2);
    static const char *k[] = { "?", "CREATE_PROCESS", "DESTROY_PROCESS", "REGISTER", "inherited", "?" };
    for (;;) {
        in = g_eseq;
        if (!ioc(d, 6, &in, 4, b, sizeof(b), &e) || !b[1]) break;
        for (i = 0; i < b[1]; i++) fprintf(lg, "    evt %4lu %-15s cur %08lx  a %08lx  b %08lx\n", x[i].seq, k[x[i].kind < 6 ? x[i].kind : 5], x[i].cur, x[i].a, x[i].b);
        g_eseq = b[0];
    }
}
static void dump_diag(HANDLE d)
{
    DWORD o[300], e, n = ioc(d, 4, NULL, 0, o, sizeof(o), &e), i;
    fprintf(lg, "    DIAG: cur %08lx, %lu registrations, hook %lu\n", o[0], o[1], o[2]);
    for (i = 11; i + 3 < n / 4; i += 4) fprintf(lg, "      reg %08lx flags %lx how %lu parent %08lx\n", o[i], o[i + 1], o[i + 2], o[i + 3]);
}
typedef struct { DWORD seq, proc, extra; BYTE fn, verdict; WORD opt; BYTE flags, drive; WORD pad; char path[44]; } LOGE;
static DWORD g_seq;
static void dump_log(HANDLE d, DWORD want_proc, int *reg, int *deny, int *create, int *destroy)
{
    static DWORD b[2 + 64 * 16]; DWORD e, in, i; LOGE *x = (LOGE *)(b + 2);
    *reg = *deny = *create = *destroy = 0;
    for (;;) {
        in = g_seq;
        if (!ioc(d, 3, &in, 4, b, sizeof(b), &e) || !b[1]) break;
        for (i = 0; i < b[1]; i++) {
            fprintf(lg, "    log %4lu proc %08lx x %08lx fn %3u v%u opt %04x fl %02x %c: %s\n", x[i].seq, x[i].proc, x[i].extra, x[i].fn, x[i].verdict, x[i].opt, x[i].flags, x[i].drive ? '@' + x[i].drive : '-', x[i].path);
            if (x[i].fn == 0x80 && x[i].proc == want_proc) (*reg)++;
            if (x[i].fn == 0x81) (*create)++;
            if (x[i].fn == 0x82) (*destroy)++;
            if (x[i].fn < 0x80 && x[i].verdict) (*deny)++;
        }
        g_seq = b[0];
    }
}
static DWORD run_child(const char *mode, HANDLE d, DWORD *chproc)
{
    char cmd[MAX_PATH + 64], path[MAX_PATH]; STARTUPINFOA si; PROCESS_INFORMATION pi; HANDLE ev; DWORD r = 999, e, o[64];
    ev = CreateEventA(NULL, TRUE, FALSE, "SbxVxdProbe");
    GetModuleFileNameA(NULL, path, MAX_PATH); lstrcpyA(cmd, "\""); lstrcatA(cmd, path); lstrcatA(cmd, "\" x "); lstrcatA(cmd, mode); lstrcatA(cmd, " SbxVxdProbe");
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    *chproc = 0;
    if (!CreateProcessA(path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { check("start child", 0, GetLastError(), 0); return r; }
    if (WaitForSingleObject(ev, 60000) == WAIT_OBJECT_0) {
        DWORD n = ioc(d, 4, NULL, 0, o, sizeof(o), &e);
        check("while the child is registered: DIAG lists 1 registration, hook installed", n >= 13 * 4 && o[1] >= 1 && o[2] == 1, o[1], o[2]);
        if (n >= 13 * 4) *chproc = o[11];
        r = try_open("C:\\AUTOEXEC.BAT", GENERIC_READ, OPEN_EXISTING);
        check("unregistered parent reads C:\\AUTOEXEC.BAT meanwhile", r == 0, r, 0);
    } else check("child signalled", 0, 0, 0);
    WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &r);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ev);
    Sleep(500);
    return r;
}
static void copy_child_log(const char *p)
{
    FILE *f = fopen(p, "r"); char l[300];
    if (!f) { check("child log readable", 0, 0, 0); return; }
    while (fgets(l, sizeof(l), f)) {
        fprintf(lg, "  | %s", l);
        if (!strncmp(l, "FAIL", 4)) nfail++;
        if (!strncmp(l, "PASS", 4)) npass++;
    }
    fclose(f);
}

int main(int argc, char **argv)
{
    HANDLE d; DWORD e, o[64], n, ver = 0, me, ch, ex; int rg, dn, cr, ds;
    if (argc > 3 && !strcmp(argv[1], "x")) return child(argc, argv);
    if (argc > 2 && !strcmp(argv[1], "dump")) {                      /* SBXVXD dump <log>: the VxD's state, events and log */
        int a, b2, c, x; if (!(lg = fopen(argv[2], "w")) || (d = dev()) == INVALID_HANDLE_VALUE) return 1;
        dump_diag(d); dump_events(d); dump_log(d, 0, &a, &b2, &c, &x); fclose(lg); return 0;
    }
    if (!(lg = fopen(argc > 1 ? argv[1] : "SBXVXD.TXT", "w"))) return 1;
    d = dev();
    check("KXSBX.VXD opened", d != INVALID_HANDLE_VALUE, GetLastError(), 0);
    if (d == INVALID_HANDLE_VALUE) goto done;
    if (argc > 2) { DWORD m = strtoul(argv[2], NULL, 16); ioc(d, 7, &m, 4, NULL, 0, &e); check("hook mask set (test)", e == 0, m, e); }
    ioc(d, 1, NULL, 0, &ver, 4, &e);
    check("VERSION 2", ver == 2, ver, e);
    n = ioc(d, 4, NULL, 0, o, sizeof(o), &e); me = o[0];
    check("DIAG", n >= 11 * 4, n, e);
    fprintf(lg, "  current process handle %08lx, registrations %lu, hook %lu\n  IDT 21h %08lx %08lx  30h %08lx %08lx  31h %08lx %08lx\n  PM vector 31h %04lx:%08lx\n",
            o[0], o[1], o[2], o[3], o[4], o[5], o[6], o[7], o[8], o[9], o[10]);
    {   static DWORD t[2 + 1024]; DWORD i, dv; static const DWORD devs[] = { 1, 0x2A, 0x40, 0x2B, 0x27, 0x0F };
        for (dv = 0; dv < 6; dv++) {
            DWORD in = devs[dv]; n = ioc(d, 8, &in, 4, t, sizeof(t), &e);
            fprintf(lg, "  device %02lx: Win32 table %08lx, %lu services:", devs[dv], n ? t[0] : 0, n ? t[1] : 0);
            for (i = 2; i < n / 4; i++) fprintf(lg, " %08lx", t[i]);
            fprintf(lg, "\n");
        } }
    n = ioc(d, 4, NULL, 0, o, sizeof(o), &e);
    check("the process handle is stable within a process", o[0] == me && me, o[0], me);
    check("nothing registered, no hook at the start", o[1] == 0 && o[2] == 0, o[1], o[2]);
    { DWORD s[64]; dump_log(d, 0, &rg, &dn, &cr, &ds); (void)s; }
    dump_events(d);
    { FILE *f = fopen("C:\\SBXP.TXT", "w"); if (f) { fputs("parent", f); fclose(f); } }

    fprintf(lg, "--- audit child\n");
    ex = run_child("audit", d, &ch);
    dump_events(d); dump_diag(d);
    copy_child_log("C:\\SBXA.TXT");
    check("audit child: no failures", ex == 0, ex, 0);
    check("the child's handle differs from the parent's", ch && ch != me, ch, me);
    dump_log(d, ch, &rg, &dn, &cr, &ds);
    check("log: the child's REGISTER", rg == 1, rg, 0);
    check("log: would-deny verdicts for AUTOEXEC.BAT, EDIT.COM, write-open, create, delete, int 21h", dn >= 6, dn, 0);
    check("log: CREATE_PROCESS of the grandchild, DESTROY_PROCESS of child and grandchild", cr >= 1 && ds >= 2, cr, ds);
    { FILE *f = fopen("C:\\SBXA.TXT", "r"); (void)f; if (f) fclose(f); }
    n = ioc(d, 4, NULL, 0, o, sizeof(o), &e);
    check("after the child ended: no registration, hook removed", o[1] == 0 && o[2] == 0, o[1], o[2]);

    fprintf(lg, "--- enforcing child\n");
    DeleteFileA("C:\\SBXW.TXT");
    ex = run_child("enforce", d, &ch);
    dump_events(d); dump_diag(d);
    copy_child_log("C:\\SBXW.TXT");
    check("enforcing child: no failures", ex == 0, ex, 0);
    dump_log(d, ch, &rg, &dn, &cr, &ds);
    check("log: refusals recorded", dn >= 6, dn, 0);
    check("C:\\SBXX.TXT was not created", GetFileAttributesA("C:\\SBXX.TXT") == INVALID_FILE_ATTRIBUTES, 0, 0);
    check("C:\\SBXP.TXT still there", GetFileAttributesA("C:\\SBXP.TXT") != INVALID_FILE_ATTRIBUTES, 0, 0);
    n = ioc(d, 4, NULL, 0, o, sizeof(o), &e);
    check("after the child ended: no registration, hook removed", o[1] == 0 && o[2] == 0, o[1], o[2]);
    fprintf(lg, "--- two registrations with different paths at the same time (each keeps its own)\n"); fflush(lg);
    {   char cmd[MAX_PATH + 64], path[MAX_PATH]; STARTUPINFOA si; PROCESS_INFORMATION pi[2]; DWORD x[2] = { 999, 999 }; int k, ok = 1;
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, "SbxPsGo"), rdy[2];
        rdy[0] = CreateEventA(NULL, TRUE, FALSE, "SbxPs1"); rdy[1] = CreateEventA(NULL, TRUE, FALSE, "SbxPs2");
        DeleteFileA("C:\\SBXQ1.TXT"); DeleteFileA("C:\\SBXQ2.TXT");
        GetModuleFileNameA(NULL, path, MAX_PATH);
        for (k = 0; k < 2; k++) {
            lstrcpyA(cmd, path); lstrcatA(cmd, k ? " x pset2 none" : " x pset1 none");
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            if (!CreateProcessA(path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi[k])) { ok = 0; break; }
            if (WaitForSingleObject(rdy[k], 30000) != WAIT_OBJECT_0) ok = 0;      /* registered before the next one starts */
        }
        n = ioc(d, 4, NULL, 0, o, sizeof(o), &e);
        check("both children registered at once", ok && o[1] == 2, ok, o[1]);
        SetEvent(go);
        for (k = 0; k < 2 && ok; k++) { WaitForSingleObject(pi[k].hProcess, 30000); GetExitCodeProcess(pi[k].hProcess, &x[k]); CloseHandle(pi[k].hProcess); CloseHandle(pi[k].hThread); }
        check("first child: writes its own path, the second's refused", x[0] == 0, x[0], 0);
        check("second child: writes its own path (not the first's set), the first's refused", x[1] == 0, x[1], 0);
        CloseHandle(go); CloseHandle(rdy[0]); CloseHandle(rdy[1]);
        DeleteFileA("C:\\SBXQ1.TXT"); DeleteFileA("C:\\SBXQ2.TXT");
        Sleep(500);
        n = ioc(d, 4, NULL, 0, o, sizeof(o), &e);
        check("after both ended: no registration, hook removed", o[1] == 0 && o[2] == 0, o[1], o[2]);
    }
    fprintf(lg, "--- int 31h from 32-bit code in a registered process (sbxprobe A14; unregistered it hangs Windows)\n"); fflush(lg);
    {   char cmd[MAX_PATH + 64], path[MAX_PATH]; STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD x = 0, w;
        GetModuleFileNameA(NULL, path, MAX_PATH); lstrcpyA(cmd, path); lstrcatA(cmd, " x i31 none");
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        if (CreateProcessA(path, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            w = WaitForSingleObject(pi.hProcess, 30000); GetExitCodeProcess(pi.hProcess, &x);
            check("the process ended with an access violation (C0000005), Windows still runs", w == WAIT_OBJECT_0 && x == 0xC0000005UL, w, x);
            if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        } else check("start i31 child", 0, GetLastError(), 0);
        dump_events(d);
    }
    n = ioc(d, 4, NULL, 0, o, sizeof(o), &e);
    check("after it: no registration, hooks removed", o[1] == 0 && o[2] == 0, o[1], o[2]);
    check("the parent itself was never registered (STATUS 0)", (ioc(d, 5, NULL, 0, o, 4, &e), o[0] == 0), o[0], e);
done:
    DeleteFileA("C:\\SBXP.TXT"); DeleteFileA("C:\\SBXX.TXT");
    fprintf(lg, "%d passed, %d failed\n", npass, nfail); fclose(lg);
    return nfail;
}
