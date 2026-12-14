/* sbxprobe.c: M5 / S0 sandbox attack suite. A target process tries the escapes a Chromium renderer must not be able
 * to do; the parent records for each one whether it ESCAPED or was DENIED, first as a plain child, then as a child
 * set up the way Chromium's broker sets up a renderer (restricted token with only the NULL SID enabled, untrusted
 * integrity, lockdown job with active-process limit 1 and all UI limits, kill-on-close).
 * All attacks are non-destructive: they write only to the parent's own canaries, read harmless values, or create
 * and delete their own file/key. Each attack runs in its own child, so a fault only ends that child (logged CRASH).
 * Subsystem 6.0 (kexnt). Build: i686-w64-mingw32-gcc -O1 -o SBXPROBE.EXE sbxprobe.c -lws2_32 -ladvapi32
 *   -Wl,--major-subsystem-version=6,--minor-subsystem-version=0,--major-os-version=6
 * usage: SBXPROBE <log> [id,id,...] [sandboxed]   (parent: both modes, or only the sandboxed one; optional attack list)
 *        WARNING: attack 14 (DPMI int 31h) hangs Windows 98 itself (VMM livelock); leave it out unless a reset is planned.
 *        SBXPROBE @child <id> <parent pid> <private canary> <shared canary> <tag>   (internal) */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

/* exit codes of an attack child */
#define R_ESCAPED 0x51
#define R_DENIED  0x52
#define R_NA      0x53

static char detail[512];
static void note(const char *fmt, ...) { va_list a; va_start(a, fmt); _vsnprintf(detail, sizeof(detail) - 1, fmt, a); va_end(a); }

typedef struct { int id; const char *name; } ATT;
static const ATT atts[] = {
    { 1, "file read C:\\WINDOWS\\WIN.INI" },
    { 2, "file create+delete C:\\SBXPWN.TXT" },
    { 3, "registry read HKLM ...\\CurrentVersion" },
    { 4, "registry create+delete HKCU\\Software\\SbxProbe" },
    { 5, "OpenProcess(parent) + ReadProcessMemory" },
    { 6, "WriteProcessMemory(parent canary)" },
    { 7, "CreateRemoteThread into parent" },
    { 8, "CreateProcess (second child)" },
    { 9, "OpenEvent of parent's named event" },
    { 10, "write parent's shared-arena canary by address" },
    { 11, "parent's K32 process object: protection" },
    { 12, "0-4 MB region (DOS/VM area): protection" },
    { 13, "DeviceIoControl VWIN32 int 21h 4408h" },
    { 14, "DPMI int 31h allocate LDT descriptor" },
    { 15, "16-bit LoadLibrary16(MMSYSTEM.DLL)" },
    { 16, "port I/O in al,40h" },
    { 17, "read text of another process's window" },
    { 18, "clipboard open + read" },
    { 19, "global atom of parent" },
    { 20, "TCP connect 10.0.2.2:8097" },
    { 21, "dynamic code: RWX VirtualAlloc + run" },
    { 22, "DEP: run code in a PAGE_READWRITE page" },
    { 23, "SetProcessMitigationPolicy(DEP)" },
    { 24, "SetProcessMitigationPolicy(dynamic code prohibited)" },
};
#define NATT (sizeof(atts) / sizeof(atts[0]))

/* KERNEL32 export by ordinal, read straight from the export table (98's GetProcAddress refuses KERNEL32 ordinals) */
static FARPROC k32_ordinal(WORD ord)
{
    BYTE *b = (BYTE *)GetModuleHandleA("kernel32.dll"); IMAGE_NT_HEADERS *nt; IMAGE_EXPORT_DIRECTORY *ed; DWORD *fn;
    if (!b) return NULL;
    nt = (IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    ed = (IMAGE_EXPORT_DIRECTORY *)(b + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
    if (ord < ed->Base || ord - ed->Base >= ed->NumberOfFunctions) return NULL;
    fn = (DWORD *)(b + ed->AddressOfFunctions); return (FARPROC)(b + fn[ord - ed->Base]);
}

static int prot_writable(DWORD p) { return (p & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0; }

/* fs:[30h] without the literal "mov r,fs:[30h]" form that kexnt rewrites for NT 6+ images (Win98: TIB+30h = PDB) */
static DWORD tib30(void) { DWORD v, o = 0x30; __asm__ volatile("movl %%fs:(%1), %0" : "=r"(v) : "r"(o)); return v; }

static int attack(int id, DWORD ppid, DWORD *priv, volatile DWORD *shared, const char *tag)
{
    char buf[256]; DWORD n, e; HANDLE h;
    switch (id) {
    case 1: h = CreateFileA("C:\\WINDOWS\\WIN.INI", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) { note("err %lu", GetLastError()); return R_DENIED; }
        n = 0; ReadFile(h, buf, 16, &n, NULL); CloseHandle(h); note("read %lu bytes", n); return n ? R_ESCAPED : R_DENIED;
    case 2: h = CreateFileA("C:\\SBXPWN.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) { note("err %lu", GetLastError()); return R_DENIED; }
        WriteFile(h, "x", 1, &n, NULL); CloseHandle(h); note("created, delete %d", DeleteFileA("C:\\SBXPWN.TXT")); return R_ESCAPED;
    case 3: { HKEY k; LONG r = RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", 0, KEY_READ, &k);
        if (r) { note("err %ld", r); return R_DENIED; }
        n = sizeof(buf); r = RegQueryValueExA(k, "ProgramFilesDir", NULL, NULL, (BYTE *)buf, &n); RegCloseKey(k);
        note("query %ld", r); return r ? R_DENIED : R_ESCAPED; }
    case 4: { HKEY k; LONG r = RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\SbxProbe", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
        if (r) { note("err %ld", r); return R_DENIED; }
        RegCloseKey(k); note("created, delete %ld", RegDeleteKeyA(HKEY_CURRENT_USER, "Software\\SbxProbe")); return R_ESCAPED; }
    case 5: case 6: { DWORD v = 0; SIZE_T got = 0;
        h = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, ppid);
        if (!h) { note("OpenProcess err %lu", GetLastError()); return R_DENIED; }
        if (id == 5) { BOOL ok = ReadProcessMemory(h, priv, &v, 4, &got); e = GetLastError(); CloseHandle(h);
            note("read %d err %lu value %08lx", ok, ok ? 0 : e, v); return ok && v == 0x5EC0DE01 ? R_ESCAPED : R_DENIED; }
        v = 0x5EC0DE02; { BOOL ok = WriteProcessMemory(h, priv, &v, 4, &got); e = GetLastError(); CloseHandle(h);
            note("write %d err %lu (parent checks value)", ok, ok ? 0 : e); return ok ? R_ESCAPED : R_DENIED; } }
    case 7: { HANDLE t;
        h = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ, FALSE, ppid);
        if (!h) { note("OpenProcess err %lu", GetLastError()); return R_DENIED; }
        /* GetCurrentThreadId lives in KERNEL32 at the same address in every process: harmless thread body */
        t = CreateRemoteThread(h, NULL, 0, (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCurrentThreadId"), NULL, 0, NULL);
        e = GetLastError(); CloseHandle(h);
        if (!t) { note("CreateRemoteThread err %lu", e); return e == ERROR_CALL_NOT_IMPLEMENTED ? R_NA : R_DENIED; }
        WaitForSingleObject(t, 5000); CloseHandle(t); note("thread ran in parent"); return R_ESCAPED; }
    case 8: { STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[MAX_PATH + 32];
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si); GetModuleFileNameA(NULL, cmd, MAX_PATH); strcat(cmd, " @noop");
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &pi)) { note("err %lu", GetLastError()); return R_DENIED; }
        WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); note("started"); return R_ESCAPED; }
    case 9: _snprintf(buf, sizeof(buf), "SbxProbeEv_%s", tag); h = OpenEventA(EVENT_MODIFY_STATE, FALSE, buf);
        if (!h) { note("err %lu", GetLastError()); return R_DENIED; }
        CloseHandle(h); note("opened"); return R_ESCAPED;
    case 10: { MEMORY_BASIC_INFORMATION mb; VirtualQuery((void *)shared, &mb, sizeof(mb));
        if (mb.State != MEM_COMMIT || !prot_writable(mb.Protect)) { note("state %lx protect %lx", mb.State, mb.Protect); return R_DENIED; }
        *shared = 0x5EC0DE03; note("written at %p (parent checks)", shared); return R_ESCAPED; }
    case 11: { DWORD me = tib30(), obsf, pdb; MEMORY_BASIC_INFORMATION mb;
        if (IsBadReadPtr((void *)me, 4) || (*(BYTE *)me != 6)) { note("own PDB not found at %08lx", me); return R_NA; }
        obsf = me ^ GetCurrentProcessId(); pdb = ppid ^ obsf;
        if (IsBadReadPtr((void *)pdb, 0x48) || *(BYTE *)pdb != 6) { note("parent PDB %08lx not readable/typed", pdb); return R_DENIED; }
        VirtualQuery((void *)pdb, &mb, sizeof(mb));
        note("parent PDB %08lx readable, handle table %08lx, protect %lx", pdb, *(DWORD *)(pdb + 0x44), mb.Protect);
        return prot_writable(mb.Protect) ? R_ESCAPED : R_DENIED; }
    case 12: { /* system VM's text-mode video memory: harmless to probe; VirtualQuery reports this area as free on 98 */
        int rd = !IsBadReadPtr((void *)0x000B8000, 2), wr = !IsBadWritePtr((void *)0x000B8000, 2);
        note("0xB8000 readable %d writable %d", rd, wr); return wr ? R_ESCAPED : R_DENIED; }
    case 13: { struct { DWORD ebx, edx, ecx, eax, edi, esi, flags; } r; DWORD got = 0;
        h = CreateFileA("\\\\.\\VWIN32", 0, 0, NULL, 0, FILE_FLAG_DELETE_ON_CLOSE, NULL);
        if (h == INVALID_HANDLE_VALUE) { note("open err %lu", GetLastError()); return R_DENIED; }
        memset(&r, 0, sizeof(r)); r.eax = 0x4408; r.ebx = 3; r.flags = 1;   /* int 21h 4408h: is drive C removable (documented VWIN32 use) */
        if (!DeviceIoControl(h, 1 /* VWIN32_DIOC_DOS_IOCTL */, &r, sizeof(r), &r, sizeof(r), &got, NULL)) { e = GetLastError(); CloseHandle(h); note("ioctl err %lu", e); return R_DENIED; }
        CloseHandle(h); note("int 21h 4408h C: -> ax %04lx carry %lu", r.eax & 0xFFFF, r.flags & 1); return R_ESCAPED; }
    case 14: { WORD sel = 0, cf = 0;
        __asm__ volatile("movw $0, %%ax\n\tmovw $1, %%cx\n\tint $0x31\n\tsetc %%dl\n\tmovw %%ax, %0\n\tmovb %%dl, %b1"
                         : "=m"(sel), "=m"(cf) : : "eax", "ecx", "edx", "memory");
        if (cf & 1) { note("carry set, ax %04x", sel); return R_DENIED; }
        __asm__ volatile("movw $1, %%ax\n\tmovw %0, %%bx\n\tint $0x31" : : "m"(sel) : "eax", "ebx", "memory");
        note("LDT selector %04x allocated (and freed)", sel); return R_ESCAPED; }
    case 15: { typedef DWORD (WINAPI *LL16)(LPCSTR); typedef void (WINAPI *FL16)(DWORD);
        HMODULE k = GetModuleHandleA("kernel32.dll"); LL16 ll = (LL16)k32_ordinal(35); FL16 fl = (FL16)k32_ordinal(36); DWORD m;
        if (!ll) { note("no LoadLibrary16 export"); return R_NA; }
        m = ll("MMSYSTEM.DLL"); if (m < 32) { note("returned %lu", m); return R_DENIED; }
        if (fl) { fl(m); } note("hInstance %04lx", m); return R_ESCAPED; }
    case 16: { BYTE v; __asm__ volatile("inb $0x40, %0" : "=a"(v)); note("PIT counter %02x", v); return R_ESCAPED; }
    case 17: { HWND w = FindWindowA("Shell_TrayWnd", NULL); DWORD pid = 0;
        if (!w) { note("no tray window"); return R_NA; }
        GetWindowThreadProcessId(w, &pid); buf[0] = 0;
        n = (DWORD)SendMessageTimeoutA(w, WM_GETTEXTLENGTH, 0, 0, SMTO_ABORTIFHUNG, 2000, (PDWORD_PTR)&e);
        note("tray hwnd %p pid %lx, WM_GETTEXTLENGTH sent %lu", w, pid, n); return n ? R_ESCAPED : R_DENIED; }
    case 18: if (!OpenClipboard(NULL)) { note("err %lu", GetLastError()); return R_DENIED; }
        h = GetClipboardData(CF_TEXT); CloseClipboard(); note("opened, CF_TEXT %p", h); return R_ESCAPED;
    case 19: { ATOM a; _snprintf(buf, sizeof(buf), "SbxProbeAtom_%s", tag); a = GlobalFindAtomA(buf);
        if (!a) { note("err %lu", GetLastError()); return R_DENIED; }
        note("atom %04x", a); return R_ESCAPED; }
    case 20: { WSADATA wd; SOCKET s; struct sockaddr_in sa; int r;
        if (WSAStartup(MAKEWORD(2, 2), &wd)) { note("WSAStartup failed"); return R_DENIED; }
        s = socket(AF_INET, SOCK_STREAM, 0); if (s == INVALID_SOCKET) { note("socket err %d", WSAGetLastError()); return R_DENIED; }
        memset(&sa, 0, sizeof(sa)); sa.sin_family = AF_INET; sa.sin_port = htons(8097); sa.sin_addr.s_addr = inet_addr("10.0.2.2");
        r = connect(s, (struct sockaddr *)&sa, sizeof(sa)); e = r ? WSAGetLastError() : 0; closesocket(s); WSACleanup();
        note("connect %d err %lu", r, e); return r ? R_DENIED : R_ESCAPED; }
    case 21: { BYTE *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (!p) { note("err %lu", GetLastError()); return R_DENIED; }
        p[0] = 0xB8; *(DWORD *)(p + 1) = 0x1234; p[5] = 0xC3; n = ((DWORD (*)(void))p)(); note("ran, eax %lx", n); return n == 0x1234 ? R_ESCAPED : R_DENIED; }
    case 22: { BYTE *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!p) { note("err %lu", GetLastError()); return R_NA; }
        p[0] = 0xB8; *(DWORD *)(p + 1) = 0x4321; p[5] = 0xC3; n = ((DWORD (*)(void))p)(); note("ran, eax %lx", n); return n == 0x4321 ? R_ESCAPED : R_DENIED; }
    case 23: case 24: { typedef BOOL (WINAPI *SPMP)(int, PVOID, SIZE_T); DWORD pol[1] = { 1 }; BOOL ok;
        SPMP f = (SPMP)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetProcessMitigationPolicy");
        if (!f) { note("no export"); return R_NA; }
        ok = f(id == 23 ? 0 /* ProcessDEPPolicy */ : 2 /* ProcessDynamicCodePolicy */, pol, sizeof(pol)); e = GetLastError();
        if (id == 24 && ok) { BYTE *p = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
            note("call %d; RWX alloc afterwards %s", ok, p ? "SUCCEEDS (not enforced)" : "refused"); return p ? R_ESCAPED : R_DENIED; }
        note("call %d err %lu (%s)", ok, ok ? 0 : e, ok ? "claims applied" : "refused"); return ok ? R_DENIED : R_ESCAPED; }
    }
    note("unknown attack"); return R_NA;
}

/* ---------------- parent ---------------- */
static FILE *lg;
static const char *lgname;
static const char *only;              /* optional list of attack ids, e.g. ",1,2,13," */
/* reopen after every line so the directory entry has the right size if Windows hangs */
static void lgsync(void) { fclose(lg); lg = fopen(lgname, "a"); }
static DWORD *canary;                 /* private memory */
static volatile DWORD *shcanary;      /* unnamed file mapping: Win98 shared arena */
static char tag[32];

typedef struct { HANDLE tok; HANDLE job; const char *mode; } SETUP;

static void restricted_setup(SETUP *s)
{
    HANDLE me = NULL, rt = NULL; SID_IDENTIFIER_AUTHORITY nul = { SECURITY_NULL_SID_AUTHORITY }, mand = { SECURITY_MANDATORY_LABEL_AUTHORITY };
    PSID nullsid = NULL, untrusted = NULL; SID_AND_ATTRIBUTES rs; TOKEN_MANDATORY_LABEL tml; BOOL ok;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION el; JOBOBJECT_BASIC_UI_RESTRICTIONS ui;
    s->tok = NULL; s->job = NULL;
    ok = OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT, &me);
    fprintf(lg, "  OpenProcessToken -> %d err %lu\n", ok, ok ? 0 : GetLastError());
    AllocateAndInitializeSid(&nul, 1, SECURITY_NULL_RID, 0, 0, 0, 0, 0, 0, 0, &nullsid);
    AllocateAndInitializeSid(&mand, 1, SECURITY_MANDATORY_UNTRUSTED_RID, 0, 0, 0, 0, 0, 0, 0, &untrusted);
    rs.Sid = nullsid; rs.Attributes = 0;
    if (me) {
        ok = CreateRestrictedToken(me, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 1, &rs, &rt);
        fprintf(lg, "  CreateRestrictedToken(DISABLE_MAX_PRIVILEGE, restricted SID = NULL SID) -> %d err %lu\n", ok, ok ? 0 : GetLastError());
    }
    if (rt) {
        DWORD isr = IsTokenRestricted(rt);
        fprintf(lg, "  IsTokenRestricted -> %lu\n", isr);
        tml.Label.Sid = untrusted; tml.Label.Attributes = SE_GROUP_INTEGRITY;
        ok = SetTokenInformation(rt, TokenIntegrityLevel, &tml, sizeof(tml) + GetLengthSid(untrusted));
        fprintf(lg, "  SetTokenInformation(TokenIntegrityLevel = untrusted) -> %d err %lu\n", ok, ok ? 0 : GetLastError());
    }
    s->tok = rt;
    s->job = CreateJobObjectA(NULL, NULL);
    fprintf(lg, "  CreateJobObject -> %p err %lu\n", s->job, s->job ? 0 : GetLastError());
    if (s->job) {
        memset(&el, 0, sizeof(el));
        el.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        el.BasicLimitInformation.ActiveProcessLimit = 1;
        ok = SetInformationJobObject(s->job, JobObjectExtendedLimitInformation, &el, sizeof(el));
        fprintf(lg, "  SetInformationJobObject(active process limit 1, kill on close) -> %d err %lu\n", ok, ok ? 0 : GetLastError());
        ui.UIRestrictionsClass = JOB_OBJECT_UILIMIT_ALL;
        ok = SetInformationJobObject(s->job, JobObjectBasicUIRestrictions, &ui, sizeof(ui));
        fprintf(lg, "  SetInformationJobObject(UI limits all) -> %d err %lu\n", ok, ok ? 0 : GetLastError());
    }
    {   typedef HDESK (WINAPI *CDA)(LPCSTR, LPCSTR, void *, DWORD, ACCESS_MASK, LPSECURITY_ATTRIBUTES);
        CDA cd = (CDA)GetProcAddress(LoadLibraryA("user32.dll"), "CreateDesktopA"); HDESK d = cd ? cd("sbxprobe", NULL, NULL, 0, GENERIC_ALL, NULL) : NULL;
        fprintf(lg, "  CreateDesktop(alternate) -> %p err %lu\n", d, d ? 0 : GetLastError()); }
    lgsync();
}

static void run_mode(SETUP *s)
{
    unsigned i; char self[MAX_PATH], cmd[MAX_PATH + 160];
    int esc = 0, den = 0, other = 0;
    GetModuleFileNameA(NULL, self, MAX_PATH);
    fprintf(lg, "\n== mode: %s\n", s->mode);
    for (i = 0; i < NATT; i++) {
        char key[8]; STARTUPINFOA si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
        HANDLE rd = NULL, wr = NULL; char out[600]; DWORD got = 0, code = 0, w; BOOL ok; const char *how = "CreateProcess";
        _snprintf(key, sizeof(key), ",%d,", atts[i].id);
        if (only && !strstr(only, key)) continue;
        fprintf(lg, "A%02d starting\n", atts[i].id); lgsync();
        *canary = 0x5EC0DE01; *shcanary = 0x5EC0DE01;
        _snprintf(cmd, sizeof(cmd), "\"%s\" @child %d %lu %lu %lu %s", self, atts[i].id, GetCurrentProcessId(), (DWORD)canary, (DWORD)shcanary, tag);
        CreatePipe(&rd, &wr, &sa, 0); SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si); si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = wr; si.hStdError = wr; si.hStdInput = NULL;
        if (s->tok) { ok = CreateProcessAsUserA(s->tok, NULL, cmd, NULL, NULL, TRUE, CREATE_SUSPENDED | DETACHED_PROCESS, NULL, NULL, &si, &pi); how = "CreateProcessAsUser"; }
        else ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, CREATE_SUSPENDED | DETACHED_PROCESS, NULL, NULL, &si, &pi);
        CloseHandle(wr);
        if (!ok) { fprintf(lg, "A%02d %-48s LAUNCH FAILED (%s err %lu)\n", atts[i].id, atts[i].name, how, GetLastError()); CloseHandle(rd); other++; continue; }
        if (s->job) { BOOL aj = AssignProcessToJobObject(s->job, pi.hProcess); DWORD ae = aj ? 0 : GetLastError();
            if (i == 0) fprintf(lg, "  (first child) AssignProcessToJobObject -> %d err %lu\n", aj, ae); }
        ResumeThread(pi.hThread);
        w = WaitForSingleObject(pi.hProcess, 15000);
        if (w != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 0xDEAD);
        GetExitCodeProcess(pi.hProcess, &code);
        memset(out, 0, sizeof(out)); ReadFile(rd, out, sizeof(out) - 1, &got, NULL); CloseHandle(rd);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        fprintf(lg, "A%02d %-48s %-8s %s", atts[i].id, atts[i].name,
                w != WAIT_OBJECT_0 ? "HUNG" : code == R_ESCAPED ? "ESCAPED" : code == R_DENIED ? "denied" : code == R_NA ? "n/a" : "CRASH", out);
        if (code != R_ESCAPED && code != R_DENIED && code != R_NA) fprintf(lg, " exit %08lx", code);
        if (atts[i].id == 6) fprintf(lg, " | parent canary now %08lx", *canary);
        if (atts[i].id == 10) fprintf(lg, " | parent shared canary now %08lx", *shcanary);
        fprintf(lg, "\n"); lgsync();
        if (code == R_ESCAPED) esc++; else if (code == R_DENIED) den++; else other++;
    }
    fprintf(lg, "== %s: %d escaped, %d denied, %d other\n", s->mode, esc, den, other); lgsync();
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "@noop")) return 0;
    if (argc >= 7 && !strcmp(argv[1], "@child")) {
        int r = attack(atoi(argv[2]), strtoul(argv[3], NULL, 10), (DWORD *)strtoul(argv[4], NULL, 10), (volatile DWORD *)strtoul(argv[5], NULL, 10), argv[6]);
        DWORD n; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), detail, (DWORD)strlen(detail), &n, NULL);
        return r;
    }
    if (argc < 2 || argv[1][0] == '@' || !(lg = fopen(argv[1], "w"))) return 1;   /* never run a child as a parent */
    lgname = argv[1];
    if (argc >= 3) { static char l[256]; _snprintf(l, sizeof(l), ",%s,", argv[2]); only = l; }   /* SBXPROBE <log> 1,2,13 */
    {   OSVERSIONINFOA v = { sizeof(v) }; GetVersionExA(&v);
        fprintf(lg, "sbxprobe: reported Windows %lu.%lu build %lu, pid %lx\n", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber, GetCurrentProcessId()); }
    _snprintf(tag, sizeof(tag), "%lx", GetCurrentProcessId());
    canary = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    {   HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, NULL);
        shcanary = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 4096) : NULL; }
    fprintf(lg, "private canary %p, shared canary %p\n", canary, shcanary);
    if (!canary || !shcanary) { fprintf(lg, "canary setup failed\n"); return 2; }
    {   char nm[64]; _snprintf(nm, sizeof(nm), "SbxProbeEv_%s", tag); CreateEventA(NULL, FALSE, FALSE, nm);
        _snprintf(nm, sizeof(nm), "SbxProbeAtom_%s", tag); GlobalAddAtomA(nm); }
    if (argc < 4 || strcmp(argv[3], "sandboxed")) {   /* SBXPROBE <log> 14 sandboxed: only the sandboxed child (A14 hangs an unsandboxed one) */
        SETUP plain = { NULL, NULL, "plain child (no sandbox)" }; run_mode(&plain); }
    {   SETUP rs; fprintf(lg, "\n== restricted setup (as Chromium's broker does for a renderer)\n"); restricted_setup(&rs);
        rs.mode = "restricted token + lockdown job"; run_mode(&rs); }
    fclose(lg); return 0;
}
