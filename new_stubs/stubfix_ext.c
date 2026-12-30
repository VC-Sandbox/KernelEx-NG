/* stubfix_ext.c - Chromium imports that KernelEx 4.5.2 exports only as always-failing stubs (2026-11-02).
 * Found by cross-checking chrome.dll/chrome.exe/chrome_elf.dll imports with docs/kex_inventory.json ("_stub").
 *   GetComputerNameExA/W  - NetBIOS / DNS host name = the Windows 98 computer name, no DNS domain
 *   ReplaceFileA/W        - optional backup copy, then the replacement file takes the replaced file's name
 *                           (Chrome saves its settings this way, base::ReplaceFile / ImportantFileWriter)
 *   ConvertStringSecurityDescriptorToSecurityDescriptorA/W
 *                         - Windows 98 ignores security descriptors; any valid SDDL string gives a valid
 *                           self-relative descriptor with a NULL DACL (full access), as 9x behaves anyway
 *   CryptAcquireContextW, CryptSignHashW
 *                         - Windows 98's CryptoAPI has the ANSI functions; these convert the strings
 * Behaviour from the documentation only. */
#include "kexnt_common.h"

static BOOL to_a(LPCWSTR w, char *a, int n)
{
    if (!w) { a[0] = 0; return TRUE; }
    return WideCharToMultiByte(CP_ACP, 0, w, -1, a, n, NULL, NULL) > 0;
}

/* ---------------------------------------------------------------- GetComputerNameEx */
BOOL KEXAPI kex_GetComputerNameExA(int format, LPSTR buf, LPDWORD size)
{
    char name[MAX_COMPUTERNAME_LENGTH + 1]; DWORD n = sizeof(name), l;
    if (!size || format < 0 || format > 7) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (format == 2 || format == 6) name[0] = 0;              /* (Physical)DnsDomain: not in a domain */
    else if (!GetComputerNameA(name, &n)) return FALSE;
    if (format == 1 || format == 3 || format == 5 || format == 7)   /* DNS forms are lower case */
        { char *p; for (p = name; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32; }
    l = lstrlenA(name);
    if (!buf || *size < l + 1) { *size = l + 1; SetLastError(ERROR_MORE_DATA); return FALSE; }
    memcpy(buf, name, l + 1); *size = l;
    return TRUE;
}
BOOL KEXAPI kex_GetComputerNameExW(int format, LPWSTR buf, LPDWORD size)
{
    char name[MAX_COMPUTERNAME_LENGTH + 1]; DWORD n = sizeof(name), l;
    if (!size) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!kex_GetComputerNameExA(format, name, &n)) {
        if (GetLastError() == ERROR_MORE_DATA) *size = n;    /* never happens with our buffer; kept for safety */
        return FALSE;
    }
    l = MultiByteToWideChar(CP_ACP, 0, name, -1, NULL, 0);    /* includes the terminator */
    if (!buf || *size < l) { *size = l; SetLastError(ERROR_MORE_DATA); return FALSE; }
    MultiByteToWideChar(CP_ACP, 0, name, -1, buf, *size);
    *size = l - 1;
    return TRUE;
}

/* ---------------------------------------------------------------- ReplaceFile */
#define ERROR_UNABLE_TO_MOVE_REPLACEMENT_K   1176
#define ERROR_UNABLE_TO_REMOVE_REPLACED_K    1175
static BOOL replace_a(LPCSTR replaced, LPCSTR repl, LPCSTR backup)
{
    if (!replaced || !repl || !replaced[0] || !repl[0]) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (GetFileAttributesA(replaced) == 0xFFFFFFFF) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (GetFileAttributesA(repl) == 0xFFFFFFFF) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }
    if (backup && backup[0] && !CopyFileA(replaced, backup, FALSE)) return FALSE;
    SetFileAttributesA(replaced, FILE_ATTRIBUTE_NORMAL);
    if (!DeleteFileA(replaced)) { SetLastError(ERROR_UNABLE_TO_REMOVE_REPLACED_K); return FALSE; }
    if (!MoveFileA(repl, replaced)) {
        if (backup && backup[0]) CopyFileA(backup, replaced, FALSE);   /* put the old content back */
        SetLastError(ERROR_UNABLE_TO_MOVE_REPLACEMENT_K);
        return FALSE;
    }
    return TRUE;
}
BOOL KEXAPI kex_ReplaceFileA(LPCSTR replaced, LPCSTR repl, LPCSTR backup, DWORD flags, LPVOID ex, LPVOID res)
{ (void)flags; (void)ex; (void)res; return replace_a(replaced, repl, backup); }
BOOL KEXAPI kex_ReplaceFileW_0(LPCWSTR replaced, LPCWSTR repl, LPCWSTR backup, DWORD flags, LPVOID ex, LPVOID res)
{
    char a[MAX_PATH], b[MAX_PATH], c[MAX_PATH];
    (void)flags; (void)ex; (void)res;
    if (!replaced || !repl || !to_a(replaced, a, MAX_PATH) || !to_a(repl, b, MAX_PATH) || !to_a(backup, c, MAX_PATH)) {
        SetLastError(ERROR_INVALID_PARAMETER); return FALSE;
    }
    return replace_a(a, b, backup ? c : NULL);
}

/* ---------------------------------------------------------------- SDDL -> security descriptor */
static BOOL sddl_sd(int ok, ULONG rev, PSECURITY_DESCRIPTOR *out, PULONG len)
{
    BYTE *sd;
    if (!ok || !out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (rev != 1) { SetLastError(ERROR_UNKNOWN_REVISION); return FALSE; }
    if (!(sd = (BYTE *)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, 20))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    sd[0] = 1;                                   /* SECURITY_DESCRIPTOR_RELATIVE: revision 1 */
    *(WORD *)(sd + 2) = 0x8004;                  /* SE_SELF_RELATIVE | SE_DACL_PRESENT, DACL offset 0 = NULL DACL */
    *out = sd;
    if (len) *len = 20;
    return TRUE;
}
BOOL KEXAPI kex_ConvertStringSecurityDescriptorToSecurityDescriptorA(LPCSTR s, ULONG rev, PSECURITY_DESCRIPTOR *out, PULONG len)
{ return sddl_sd(s != NULL, rev, out, len); }
BOOL KEXAPI kex_ConvertStringSecurityDescriptorToSecurityDescriptorW(LPCWSTR s, ULONG rev, PSECURITY_DESCRIPTOR *out, PULONG len)
{ return sddl_sd(s != NULL, rev, out, len); }

/* ---------------------------------------------------------------- security descriptor -> SDDL (build 189)
 * Windows 98's ADVAPI32 has only a stub (error 120). Chromium writes its object security as SDDL first
 * (base::win::SecurityDescriptor::ToSddl) and reads it back: with the stub the string was empty, Google Chrome's
 * updater got an all-zero SECURITY_ATTRIBUTES (nLength 0), which Windows 98's CreateMutex refuses (error 87,
 * probes/gmutex.c) -> "Failed to acquire setup mutex", updater error 75075. Written from the descriptor itself
 * (absolute or self-relative): O:, G:, D: with the ACCESS_ALLOWED / ACCESS_DENIED entries, SIDs as S-1-...; a NULL
 * DACL is "D:NO_ACCESS_CONTROL". Other ACE types and the SACL are left out (Windows 98 has neither).
 * KexNG\NoSddlWrite=1: Windows 98's stub as before (A/B). No wsprintf: kexnt imports no USER32. */
static const BYTE *sd_part(const BYTE *sd, int which)          /* 0 owner, 1 group, 2 dacl */
{
    WORD ctl = *(const WORD *)(sd + 2);
    if (which == 2 && !(ctl & 0x0004)) return (const BYTE *)-1; /* no SE_DACL_PRESENT */
    if (ctl & 0x8000) {                                          /* SE_SELF_RELATIVE: offsets */
        DWORD off = *(const DWORD *)(sd + (which == 0 ? 4 : which == 1 ? 8 : 16));
        return off ? sd + off : NULL;
    }
    return *(const BYTE *const *)(sd + (which == 0 ? 4 : which == 1 ? 8 : 16));   /* SECURITY_DESCRIPTOR (32-bit) */
}
static int put_s(char *o, int at, int cap, const char *s) { while (*s) { if (at < cap - 1) o[at] = *s; at++; s++; } return at; }
static int put_num(char *o, int at, int cap, ULONGLONG v, int hex)
{
    char t[24]; int i = 0;
    do { int d = (int)(v % (hex ? 16 : 10)); t[i++] = (char)(d < 10 ? '0' + d : 'a' + d - 10); v /= (hex ? 16 : 10); } while (v);
    if (hex) at = put_s(o, at, cap, "0x");
    while (i) { if (at < cap - 1) o[at] = t[i - 1]; at++; i--; }
    return at;
}
static int put_sid(char *o, int at, int cap, const BYTE *sid)
{
    int i; ULONGLONG auth = 0;
    if (IsBadReadPtr(sid, 8) || sid[0] != 1 || sid[1] > 15 || IsBadReadPtr(sid, 8 + 4 * sid[1])) return -1;
    for (i = 2; i < 8; i++) auth = (auth << 8) | sid[i];
    at = put_s(o, at, cap, "S-1-"); at = put_num(o, at, cap, auth, 0);
    for (i = 0; i < sid[1]; i++) { at = put_s(o, at, cap, "-"); at = put_num(o, at, cap, *(const DWORD *)(sid + 8 + 4 * i), 0); }
    return at;
}
static BOOL sd_sddl(PSECURITY_DESCRIPTOR psd, DWORD rev, DWORD info, char **out, PULONG len)
{
    const BYTE *sd = (const BYTE *)psd, *p; char *o; int at = 0, cap = 4096;
    if (!sd || !out || IsBadReadPtr(sd, 20)) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (rev != 1) { SetLastError(ERROR_UNKNOWN_REVISION); return FALSE; }
    if (sd[0] != 1) { SetLastError(ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    if (!(o = (char *)LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, cap))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if ((info & 1) && (p = sd_part(sd, 0))) { at = put_s(o, at, cap, "O:"); if ((at = put_sid(o, at, cap, p)) < 0) goto bad; }
    if ((info & 2) && (p = sd_part(sd, 1))) { at = put_s(o, at, cap, "G:"); if ((at = put_sid(o, at, cap, p)) < 0) goto bad; }
    if ((info & 4) && (p = sd_part(sd, 2)) != (const BYTE *)-1) {
        WORD ctl = *(const WORD *)(sd + 2);
        at = put_s(o, at, cap, "D:");
        if (ctl & 0x1000) at = put_s(o, at, cap, "P");                     /* SE_DACL_PROTECTED */
        if (ctl & 0x0400) at = put_s(o, at, cap, "AI");                    /* SE_DACL_AUTO_INHERITED */
        if (!p) at = put_s(o, at, cap, "NO_ACCESS_CONTROL");
        else {
            WORD n, i; const BYTE *ace;
            if (IsBadReadPtr(p, 8)) goto bad;
            n = *(const WORD *)(p + 4); ace = p + 8;
            for (i = 0; i < n; i++) {
                WORD sz;
                if (IsBadReadPtr(ace, 8) || (sz = *(const WORD *)(ace + 2)) < 8) goto bad;
                if (ace[0] == 0 || ace[0] == 1) {                              /* ACCESS_ALLOWED / ACCESS_DENIED */
                    BYTE f = ace[1];
                    at = put_s(o, at, cap, ace[0] ? "(D;" : "(A;");
                    if (f & 0x02) at = put_s(o, at, cap, "CI");
                    if (f & 0x01) at = put_s(o, at, cap, "OI");
                    if (f & 0x04) at = put_s(o, at, cap, "NP");
                    if (f & 0x08) at = put_s(o, at, cap, "IO");
                    if (f & 0x10) at = put_s(o, at, cap, "ID");
                    at = put_s(o, at, cap, ";"); at = put_num(o, at, cap, *(const DWORD *)(ace + 4), 1); at = put_s(o, at, cap, ";;;");
                    if ((at = put_sid(o, at, cap, ace + 8)) < 0) goto bad;
                    at = put_s(o, at, cap, ")");
                }
                ace += sz;
            }
        }
    }
    if (at >= cap) goto bad;
    o[at] = 0; *out = o; if (len) *len = (ULONG)at + 1;
    return TRUE;
bad:
    LocalFree(o); SetLastError(ERROR_INVALID_SECURITY_DESCR); return FALSE;
}
static int sd2s_off(void)
{
    static LONG off = -1;
    if (off < 0) {
        HKEY hk; DWORD v = 0, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "NoSddlWrite", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 0;
            RegCloseKey(hk);
        }
        off = v != 0;
    }
    return (int)off;
}
BOOL KEXAPI kex_ConvertSecurityDescriptorToStringSecurityDescriptorA(PSECURITY_DESCRIPTOR sd, DWORD rev, DWORD info, LPSTR *out, PULONG len)
{
    if (sd2s_off()) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return sd_sddl(sd, rev, info, out, len);
}
BOOL KEXAPI kex_ConvertSecurityDescriptorToStringSecurityDescriptorW(PSECURITY_DESCRIPTOR sd, DWORD rev, DWORD info, LPWSTR *out, PULONG len)
{
    char *a; WCHAR *w; int n; ULONG l;
    if (sd2s_off()) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!out) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!sd_sddl(sd, rev, info, &a, &l)) return FALSE;
    n = MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0);
    if (!(w = (WCHAR *)LocalAlloc(LMEM_FIXED, n * sizeof(WCHAR)))) { LocalFree(a); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    MultiByteToWideChar(CP_ACP, 0, a, -1, w, n);
    LocalFree(a);
    *out = w; if (len) *len = (ULONG)n;
    return TRUE;
}

void kex_aes_prov(ULONG_PTR h, int on);   /* build 214, aes_ext.c: AES keys on handles opened as PROV_RSA_AES */
void kex_aes_prov_ref(ULONG_PTR h, int d);
DWORD kex_strong_flags(ULONG_PTR prov, UINT alg, DWORD flags);
int kex_aes_genkey(ULONG_PTR prov, UINT alg, DWORD flags, ULONG_PTR *key);
int kex_aes_import(ULONG_PTR prov, const BYTE *d, DWORD len, DWORD flags, ULONG_PTR *key);
int kex_aes_key(ULONG_PTR h, const BYTE **key, DWORD *len);
/* ---------------------------------------------------------------- CryptoAPI wide-string entry points */
typedef BOOL (WINAPI *T_CACA)(ULONG_PTR *, LPCSTR, LPCSTR, DWORD, DWORD);
BOOL KEXAPI kex_CryptAcquireContextA(ULONG_PTR *prov, LPCSTR container, LPCSTR provider, DWORD type, DWORD flags);
BOOL KEXAPI kex_CryptAcquireContextW(ULONG_PTR *prov, LPCWSTR container, LPCWSTR provider, DWORD type, DWORD flags)
{
    static T_CACA f;
    char c[260], p[260];
    if (!f) f = (T_CACA)(void *)kex_sysproc("ADVAPI32.DLL", "CryptAcquireContextA");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!to_a(container, c, sizeof(c)) || !to_a(provider, p, sizeof(p))) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return kex_CryptAcquireContextA(prov, container ? c : NULL, provider ? p : NULL, type, flags);
}
/* build 125: CRYPT_SILENT (0x40, "never show UI") is newer than Windows 98's CryptoAPI, which rejects it with
 * NTE_BAD_FLAGS (CACQ.EXE: VERIFYCONTEXT -> ok, VERIFYCONTEXT|SILENT -> 80090009). WiX Burn hashes every cached
 * package that way ("Error 0x80090009: Failed to calculate hash", VC++ 2013 setup). Windows 98's providers show no UI,
 * so the flag is simply dropped. */
/* build 144: .NET 4 makes its RSA/DSA keys in a CRYPT_VERIFYCONTEXT handle (RSACryptoServiceProvider: CryptGenKey(
 * AT_KEYEXCHANGE, 1024 bits | CRYPT_EXPORTABLE)). Windows XP's providers keep such keys in memory; Windows 98's refuse key
 * pairs without a key container: probe crypgen.c, plain Windows 98: verify context -> CryptGenKey NTE_PERM 0x80090010;
 * a named new container -> key, signature and private export work. So in a .NET process a verify-context request without
 * a container gets a temporary key container of its own (CRYPT_NEWKEYSET, unique name), deleted when its last handle is
 * released (CryptReleaseContext / CryptContextAddRef counted). If that fails, the verify context is used as before. */
/* build 148: the container is made only when a key pair is really needed. Build 144 made one (CRYPT_NEWKEYSET) for EVERY
 * verify-context request of a .NET process and deleted it at release; since build 146 ngen/mscorsvw are .NET processes
 * too, and the runtime's strong-name identity checks (id_CheckAndFixPublicKeyAndPublicKeyToken, public clr.pdb) ask for a
 * verify context thousands of times while compiling: KEXHANG_mscorsvw showed the compiling thread inside acq()'s
 * CryptAcquireContext(NEWKEYSET), the guest CPU mostly idle, and 242 KexNG-eph-* containers were left in
 * HKCU\Software\Microsoft\Cryptography\UserKeys by processes that ended before releasing them.
 * Now: a verify-context request stays a verify context and is remembered; CryptGenKey / CryptImportKey on it that fail
 * with NTE_PERM (Windows 98: no key pair without a container) are done in a temporary container made then, tied to that
 * handle (a key handle carries its own provider) and deleted at the handle's last release. The first time one is made,
 * containers left by processes that no longer exist are deleted. */
#define EPH_N 256
typedef struct { ULONG_PTR prov, eph; LONG refs; DWORD type, mflags; char name[32]; char provider[96]; } EPH;
static EPH g_eph[EPH_N];
static volatile LONG g_ephlk;
static int kex_gate_is_clr_s(void) { int kex_gate_is_clr(void); return kex_gate_is_clr(); }
static void hex8(char *d, DWORD v) { int i; for (i = 0; i < 8; i++) d[i] = "0123456789abcdef"[(v >> (28 - 4 * i)) & 15]; d[8] = 0; }
static BOOL acq(T_CACA f, ULONG_PTR *prov, LPCSTR container, LPCSTR provider, DWORD type, DWORD flags)
{
    BOOL r = f(prov, container, provider, type, flags);
    if (r && !container && (flags & 0xF0000000UL) == 0xF0000000UL && kex_gate_is_clr_s() && (!provider || lstrlenA(provider) < 96)) {
        int i;
        kex_spin_acquire(&g_ephlk);
        for (i = 0; i < EPH_N && g_eph[i].prov; i++) ;
        if (i < EPH_N) {
            g_eph[i].prov = *prov; g_eph[i].eph = 0; g_eph[i].refs = 1; g_eph[i].type = type; g_eph[i].mflags = flags & 0x20 /* MACHINE */;
            g_eph[i].name[0] = 0; lstrcpyA(g_eph[i].provider, provider ? provider : "");
        }
        InterlockedExchange((LONG *)&g_ephlk, 0);
    }
    return r;
}
/* containers named KexNG-eph-<pid>-<n> whose process is gone (HKCU\Software\Microsoft\Cryptography\UserKeys) */
static void eph_sweep(void)
{
    static volatile LONG done; HKEY k; char nm[64]; DWORD i = 0, n; int left = 0;
    if (InterlockedExchange((LONG *)&done, 1)) return;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Cryptography\\UserKeys", 0, KEY_ALL_ACCESS, &k) != ERROR_SUCCESS) return;
    for (;;) {
        DWORD pid = 0; int j; HANDLE h;
        n = sizeof(nm);
        if (RegEnumKeyExA(k, i, nm, &n, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        if (n != 27 || memcmp(nm, "KexNG-eph-", 10)) { i++; continue; }
        for (j = 10; j < 18; j++) pid = (pid << 4) | (DWORD)(nm[j] <= '9' ? nm[j] - '0' : (nm[j] | 32) - 'a' + 10);
        if (pid == GetCurrentProcessId() || (h = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid)) != NULL) {
            if (pid != GetCurrentProcessId()) CloseHandle(h);
            i++; continue;
        }
        if (RegDeleteKeyA(k, nm) != ERROR_SUCCESS) { i++; left++; }   /* deleted: the next one moved to index i */
    }
    RegCloseKey(k);
    (void)left;
}
/* a temporary container for this verify handle (made on first need); 0 if not one of ours */
static ULONG_PTR eph_for(ULONG_PTR prov)
{
    static T_CACA a; static volatile LONG seq; int i; ULONG_PTR e = 0; EPH c; char name[32];
    if (!a) a = (T_CACA)(void *)kex_sysproc("ADVAPI32.DLL", "CryptAcquireContextA");
    if (!a || !prov) return 0;
    kex_spin_acquire(&g_ephlk);
    for (i = 0; i < EPH_N; i++) if (g_eph[i].prov == prov) break;
    if (i < EPH_N) { e = g_eph[i].eph; c = g_eph[i]; }
    InterlockedExchange((LONG *)&g_ephlk, 0);
    if (i == EPH_N || e) return e;
    eph_sweep();
    lstrcpyA(name, "KexNG-eph-"); hex8(name + 10, GetCurrentProcessId()); name[18] = '-';
    hex8(name + 19, (DWORD)InterlockedIncrement(&seq));
    if (!a(&e, name, c.provider[0] ? c.provider : NULL, c.type, 0x8 /* CRYPT_NEWKEYSET */ | c.mflags)) return 0;
    kex_spin_acquire(&g_ephlk);
    if (g_eph[i].prov == prov && !g_eph[i].eph) { g_eph[i].eph = e; lstrcpyA(g_eph[i].name, name); e = g_eph[i].eph; }
    else e = 0;
    InterlockedExchange((LONG *)&g_ephlk, 0);
    return e;
}

BOOL KEXAPI kex_CryptContextAddRef(ULONG_PTR prov, DWORD *res, DWORD flags)
{
    typedef BOOL (WINAPI *T)(ULONG_PTR, DWORD *, DWORD); static T f; BOOL r; int i;
    if (!f) f = (T)(void *)kex_sysproc("ADVAPI32.DLL", "CryptContextAddRef");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    r = f(prov, res, flags);
    if (r) kex_aes_prov_ref(prov, 1);
    if (r && prov) { kex_spin_acquire(&g_ephlk); for (i = 0; i < EPH_N; i++) if (g_eph[i].prov == prov) { g_eph[i].refs++; break; } InterlockedExchange((LONG *)&g_ephlk, 0); }
    return r;
}

BOOL KEXAPI kex_CryptReleaseContext(ULONG_PTR prov, DWORD flags)
{
    typedef BOOL (WINAPI *T)(ULONG_PTR, DWORD); static T f; static T_CACA a; BOOL r; int i; EPH e; e.prov = 0;
    if (!f) f = (T)(void *)kex_sysproc("ADVAPI32.DLL", "CryptReleaseContext");
    if (!a) a = (T_CACA)(void *)kex_sysproc("ADVAPI32.DLL", "CryptAcquireContextA");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    r = f(prov, flags);
    if (r) kex_aes_prov_ref(prov, -1);
    if (r && prov) {
        kex_spin_acquire(&g_ephlk);
        for (i = 0; i < EPH_N; i++) if (g_eph[i].prov == prov) { if (--g_eph[i].refs <= 0) { e = g_eph[i]; g_eph[i].prov = 0; } break; }
        InterlockedExchange((LONG *)&g_ephlk, 0);
        if (e.prov && e.eph && a) { ULONG_PTR x; DWORD le = GetLastError();
            f(e.eph, 0);
            a(&x, e.name, e.provider[0] ? e.provider : NULL, e.type, 0x10 /* CRYPT_DELETEKEYSET */ | e.mflags); SetLastError(le); }
    }
    return r;
}

BOOL KEXAPI kex_CryptAcquireContextA(ULONG_PTR *prov, LPCSTR container, LPCSTR provider, DWORD type, DWORD flags)
{
    static T_CACA f; BOOL r;
    if (!f) f = (T_CACA)(void *)kex_sysproc("ADVAPI32.DLL", "CryptAcquireContextA");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    r = acq(f, prov, container, provider, type, flags & ~0x40UL);
    {   void kex_ft_crypt(const char *, DWORD, DWORD, void *, int, DWORD, DWORD, DWORD, DWORD);
        kex_ft_crypt("CryptAcquireContextA type/flags/named container/prov", r, r ? 0 : GetLastError(), __builtin_return_address(0), 4,
                     type, flags, container != NULL, r && prov ? (DWORD)*prov : 0); }
    {   void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);   /* build 144 */
        kex_trace(container ? container : "crypt CryptAcquireContextA (no container) type/flags/ok/err", type, flags, r, r ? 0 : GetLastError()); }
    /* build 138: PROV_RSA_AES (24) is an XP SP3 provider type; Windows 98 defines types 1, 3 and 13 only (probe
     * cryptprov.c: 24 -> NTE_PROV_TYPE_NOT_DEF, the AES provider by name -> NTE_KEYSET_NOT_DEF). .NET 2.0 SP2 asks for it
     * on "XP or later" for its static handle (SHA1CryptoServiceProvider, RSA, Remoting identities), so all of those
     * failed with 0x80090017. The Enhanced RSA provider (type 1) offers the same RSA/SHA-1/MD5/3DES; build
     * NEXT: AES keys on such a handle are kexnt's own (aes_ext.c). */
    if (r && prov) kex_aes_prov(*prov, 0);
    if (!r && type == 24 && (GetLastError() == 0x80090017UL || GetLastError() == 0x80090019UL)) {
        r = acq(f, prov, container, "Microsoft Enhanced Cryptographic Provider v1.0", 1, flags & ~0x40UL);
        if (!r) r = acq(f, prov, container, NULL, 1, flags & ~0x40UL);
        if (r && prov) kex_aes_prov(*prov, 1);
    }
    /* build 190: "Microsoft Strong Cryptographic Provider" (Windows 2000+) is rsaenh.dll registered under a second name
     * - the same algorithms and key lengths as the Enhanced provider (only some default key lengths differ). Windows 98
     * with IE 6 registers rsaenh.dll as the Enhanced provider only, so the name gave NTE_KEYSET_NOT_DEF (0x80090019).
     * OneNote 2007 asks for it (CRYPT_VERIFYCONTEXT) while opening its notebooks, failed, and crashed in its error path. */
    if (!r && provider && GetLastError() == 0x80090019UL && !lstrcmpiA(provider, "Microsoft Strong Cryptographic Provider") && (type == 1 || type == 0)) {
        r = acq(f, prov, container, "Microsoft Enhanced Cryptographic Provider v1.0", 1, flags & ~0x40UL);
        /* build NEXT: without Internet Explorer 5.5 / 6 (128-bit encryption) Windows 98 has the Base provider only, and OneNote 2007
         * crashed as before build 190. The Base provider has the same hashes and random numbers; keys: kex_strong_flags, aes_ext.c */
        if (!r && GetLastError() == 0x80090019UL) {
            r = acq(f, prov, container, "Microsoft Base Cryptographic Provider v1.0", 1, flags & ~0x40UL);
            if (r && prov) kex_aes_prov(*prov, 2);
        }
    }
    if (!r) {   /* build 132: which provider a program wanted (the .NET 4 strong-name check) */
        static LONG n; DWORD e = GetLastError();
        if (InterlockedIncrement(&n) <= 30) {
            void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d); void kex_crashlog_text(const char *s);
            char t[300];
            kex_crashnote("CryptAcquireContext FAILED (type, flags, error, caller)", type, flags, e, (DWORD)(ULONG_PTR)__builtin_return_address(0));
            lstrcpyA(t, "    provider: "); lstrcpynA(t + 14, provider ? provider : "(default)", 260); kex_crashlog_text(t);
        }
        SetLastError(e);
    }
    return r;
}
/* build 144: CryptGenKey traced (KEXTRACE): .NET 4's RSACryptoServiceProvider key generation failed with NTE_PERM on 98 */
typedef BOOL (WINAPI *T_CGK)(ULONG_PTR, UINT, DWORD, ULONG_PTR *);
BOOL KEXAPI kex_CryptGenKey(ULONG_PTR prov, UINT alg, DWORD flags, ULONG_PTR *key)
{
    static T_CGK f; BOOL r; DWORD e;
    void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
    if (!f) f = (T_CGK)(void *)kex_sysproc("ADVAPI32.DLL", "CryptGenKey");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    flags = kex_strong_flags(prov, alg, flags);
    r = f(prov, alg, flags, key);
    e = GetLastError();
    if (!r && e == 0x80090010UL /* NTE_PERM */) { ULONG_PTR x = eph_for(prov); if (x) { r = f(x, alg, flags, key); e = GetLastError(); } }   /* build 148 */
    if (!r && e == 0x80090008UL /* NTE_BAD_ALGID */) { SetLastError(e); r = kex_aes_genkey(prov, alg, flags, key) > 0; e = GetLastError(); }
    kex_trace("crypt CryptGenKey alg/flags/ok/err", alg, flags, r, r ? 0 : e);
    {   void kex_ft_crypt(const char *, DWORD, DWORD, void *, int, DWORD, DWORD, DWORD, DWORD);
        kex_ft_crypt("CryptGenKey prov/alg/flags/key", r, r ? 0 : e, __builtin_return_address(0), 4, (DWORD)prov, alg, flags, r && key ? (DWORD)*key : 0); }
    SetLastError(e);
    return r;
}
/* build 148: importing a private key into a verify context needs a key container on Windows 98 too (see eph_for) */
typedef BOOL (WINAPI *T_CIK)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, DWORD, ULONG_PTR *);
BOOL KEXAPI kex_CryptImportKey(ULONG_PTR prov, const BYTE *data, DWORD len, ULONG_PTR pub, DWORD flags, ULONG_PTR *key)
{
    static T_CIK f; BOOL r; DWORD e;
    if (!f) f = (T_CIK)(void *)kex_sysproc("ADVAPI32.DLL", "CryptImportKey");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (kex_aes_key(pub, NULL, NULL)) { SetLastError(0x80090003UL /* NTE_BAD_KEY: a blob wrapped with an AES key */); return FALSE; }
    {   int a = kex_aes_import(prov, data, len, flags, key); if (a) return a > 0; }
    r = f(prov, data, len, pub, flags, key); e = GetLastError();
    if (!r && e == 0x80090010UL /* NTE_PERM */) { ULONG_PTR x = eph_for(prov); if (x) { r = f(x, data, len, pub, flags, key); e = GetLastError(); } }
    {   void kex_ft_crypt(const char *, DWORD, DWORD, void *, int, DWORD, DWORD, DWORD, DWORD);
        DWORD hdr = 0, bits = 0;   /* BLOBHEADER: bType, bVersion, reserved; aiKeyAlg; RSA: magic, bitlen at +8/+12 */
        if (data && len >= 8 && !IsBadReadPtr(data, len)) { hdr = *(const DWORD *)data; if (len >= 16) bits = ((const DWORD *)data)[3]; }
        kex_ft_crypt("CryptImportKey len/blobhdr/bits/pubkey|flags<<16", r, r ? 0 : e, __builtin_return_address(0), 4, len, hdr, bits,
                     (DWORD)(pub & 0xFFFF) | (flags << 16)); }
    SetLastError(e);
    return r;
}
/* build 148: once a key pair lives in the temporary container of a verify handle, the calls that name the key through
 * the PROVIDER handle go there too - CryptCreateHash (then CryptSignHash(hash, AT_...) signs with that container's key:
 * .NET RSACryptoServiceProvider.SignData, CORE20 "crypto" got NTE_PERM) and CryptGetUserKey */
static ULONG_PTR eph_have(ULONG_PTR prov)
{
    int i; ULONG_PTR e = 0;
    if (!prov) return 0;
    kex_spin_acquire(&g_ephlk);
    for (i = 0; i < EPH_N; i++) if (g_eph[i].prov == prov) { e = g_eph[i].eph; break; }
    InterlockedExchange((LONG *)&g_ephlk, 0);
    return e;
}
typedef BOOL (WINAPI *T_CCH)(ULONG_PTR, UINT, ULONG_PTR, DWORD, ULONG_PTR *);
BOOL KEXAPI kex_CryptCreateHash(ULONG_PTR prov, UINT alg, ULONG_PTR key, DWORD flags, ULONG_PTR *hash)
{
    static T_CCH f; ULONG_PTR e = eph_have(prov);
    if (!f) f = (T_CCH)(void *)kex_sysproc("ADVAPI32.DLL", "CryptCreateHash");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!kex_aes_key(key, NULL, NULL) && f(e ? e : prov, alg, key, flags, hash)) {
        void kex_ft_crypt(const char *, DWORD, DWORD, void *, int, DWORD, DWORD, DWORD, DWORD);
        kex_ft_crypt("CryptCreateHash alg/key/hash", 1, 0, __builtin_return_address(0), 3, alg, (DWORD)key, hash ? (DWORD)*hash : 0, 0);
        return TRUE;
    }
    {   int kex_swhash_create(UINT alg, ULONG_PTR key, ULONG_PTR *out);   /* build 168: authsha2_ext.c, SHA-256 */
        DWORD le = kex_aes_key(key, NULL, NULL) ? 0x80090008UL : GetLastError();
        if (le == 0x80090008UL /* NTE_BAD_ALGID */ && kex_swhash_create(alg, key, hash)) return TRUE;
        SetLastError(le); }
    return FALSE;
}
typedef BOOL (WINAPI *T_CGUK)(ULONG_PTR, DWORD, ULONG_PTR *);
BOOL KEXAPI kex_CryptGetUserKey(ULONG_PTR prov, DWORD spec, ULONG_PTR *key)
{
    static T_CGUK f; ULONG_PTR e = eph_have(prov);
    if (!f) f = (T_CGUK)(void *)kex_sysproc("ADVAPI32.DLL", "CryptGetUserKey");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(e ? e : prov, spec, key);
}

/* build 132: CryptVerifySignatureW is a stub on Windows 98 (probe rsaver.c: the A function verifies a 1024-bit
 * RSA / SHA-1 signature, the W one fails with 0x78 = ERROR_CALL_NOT_IMPLEMENTED). The .NET 4 runtime's strong-name
 * check calls the W one, so every signed assembly failed (StrongNameSignatureVerificationEx -> 0x8013141A, the .NET
 * 4.0 setup's InstallAssembly: "strong name signature could not be verified"). The description is unused by the
 * Microsoft providers (NULL is documented); it is converted and passed on. */
typedef BOOL (WINAPI *T_CVSA)(ULONG_PTR, const BYTE *, DWORD, ULONG_PTR, LPCSTR, DWORD);
BOOL KEXAPI kex_CryptVerifySignatureW(ULONG_PTR hash, const BYTE *sig, DWORD len, ULONG_PTR key, LPCWSTR desc, DWORD flags)
{
    static T_CVSA f; char d[260];
    { int kex_swhash_is(ULONG_PTR h); if (kex_swhash_is(hash)) { SetLastError(0x80090008UL); return FALSE; } }   /* build 168 */
    if (!f) f = (T_CVSA)(void *)kex_sysproc("ADVAPI32.DLL", "CryptVerifySignatureA");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!to_a(desc, d, sizeof(d))) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return f(hash, sig, len, key, desc ? d : NULL, flags);
}
/* CryptEnumProvidersW / CryptGetDefaultProviderW: the A functions, names widened (same probe family, same stub) */
typedef BOOL (WINAPI *T_CEPA)(DWORD, DWORD *, DWORD, DWORD *, LPSTR, DWORD *);
BOOL KEXAPI kex_CryptEnumProvidersW(DWORD index, DWORD *res, DWORD flags, DWORD *type, LPWSTR name, DWORD *cb)
{
    static T_CEPA f; char a[260]; DWORD n = sizeof(a), need;
    if (!f) f = (T_CEPA)(void *)kex_sysproc("ADVAPI32.DLL", "CryptEnumProvidersA");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!cb) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!f(index, res, flags, type, a, &n)) return FALSE;
    need = (DWORD)MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0) * sizeof(WCHAR);
    if (!name) { *cb = need; return TRUE; }
    if (*cb < need) { *cb = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
    MultiByteToWideChar(CP_ACP, 0, a, -1, name, (int)(*cb / sizeof(WCHAR))); *cb = need;
    return TRUE;
}
typedef BOOL (WINAPI *T_CGDA)(DWORD, DWORD *, DWORD, LPSTR, DWORD *);
BOOL KEXAPI kex_CryptGetDefaultProviderW(DWORD type, DWORD *res, DWORD flags, LPWSTR name, DWORD *cb)
{
    static T_CGDA f; char a[260]; DWORD n = sizeof(a), need;
    if (!f) f = (T_CGDA)(void *)kex_sysproc("ADVAPI32.DLL", "CryptGetDefaultProviderA");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!cb) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!f(type, res, flags, a, &n)) return FALSE;
    need = (DWORD)MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0) * sizeof(WCHAR);
    if (!name) { *cb = need; return TRUE; }
    if (*cb < need) { *cb = need; SetLastError(ERROR_MORE_DATA); return FALSE; }
    MultiByteToWideChar(CP_ACP, 0, a, -1, name, (int)(*cb / sizeof(WCHAR))); *cb = need;
    return TRUE;
}
typedef BOOL (WINAPI *T_CSHA)(ULONG_PTR, DWORD, LPCSTR, DWORD, BYTE *, DWORD *);
BOOL KEXAPI kex_CryptSignHashW(ULONG_PTR hash, DWORD key, LPCWSTR desc, DWORD flags, BYTE *sig, DWORD *len)
{
    { int kex_swhash_is(ULONG_PTR h); if (kex_swhash_is(hash)) { SetLastError(0x80090008UL); return FALSE; } }   /* build 168 */
    static T_CSHA f;
    char d[260];
    if (!f) f = (T_CSHA)(void *)kex_sysproc("ADVAPI32.DLL", "CryptSignHashA");
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!to_a(desc, d, sizeof(d))) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    return f(hash, key, desc ? d : NULL, flags, sig, len);
}

/* ---------------------------------------------------------------- service names (build 138)
 * Windows 98 has no NT service manager; KernelEx's OpenSCManager returns a placeholder handle, and the per-service
 * calls below were Windows 98 stubs failing with ERROR_CALL_NOT_IMPLEMENTED. .NET's ServiceController turns that into
 * "Service was not found" with an unexpected inner error, which WCF's ServiceModelReg (IisHelper.CheckWasInstalled,
 * probe iishelper.cs) does not expect, so WCF never registered its machine.config sections and every WCF/WF program
 * failed with "Unrecognized configuration section system.serviceModel". With no services on the system, the answer an
 * NT service manager gives is ERROR_SERVICE_DOES_NOT_EXIST. */
#define KEX_NO_SERVICE() do { SetLastError(1060 /* ERROR_SERVICE_DOES_NOT_EXIST */); } while (0)
/* build 145: one service is known - MSIServer (Windows Installer). Windows 98 has Windows Installer; it starts on demand
 * (msiexec /V) instead of as a service. The .NET Framework 4.8 setup stopped on its blocker "Windows Installer Service
 * is not available" (setup log: Service 'MSIServer' doesn't exist. Error 1060). It is reported as a demand-start service,
 * stopped until a program starts it; StartService/ControlService(stop) only change that state. */
#define KEX_MSISERVER ((ULONG_PTR)0xCAFF)
static volatile LONG g_msi_running;
static int is_msiserver_w(LPCWSTR n) { static const WCHAR m[] = L"MSISERVER"; int i; if (!n) return 0;
    for (i = 0; m[i]; i++) { WCHAR c = n[i]; if (c >= 'a' && c <= 'z') c -= 32; if (c != m[i]) return 0; } return !n[i]; }
static int is_msiserver_a(LPCSTR n) { return n && !lstrcmpiA(n, "MSIServer"); }
/* svc_ext.c (build 149): recorded NT services */
int kex_svc_is(ULONG_PTR h); ULONG_PTR kex_svc_open_a(LPCSTR n); ULONG_PTR kex_svc_open_w(LPCWSTR n); BOOL kex_svc_close(ULONG_PTR h);
BOOL kex_svc_status(ULONG_PTR h, DWORD *st); BOOL kex_svc_start(ULONG_PTR h, DWORD argc, const LPCWSTR *argv, BOOL *ok);
BOOL kex_svc_query_config(ULONG_PTR h, BYTE *buf, DWORD cb, DWORD *need, BOOL wide);
BOOL kex_svc_change_config_w(ULONG_PTR h, DWORD type, DWORD start, DWORD err, LPCWSTR path, LPCWSTR grp, DWORD *tag, LPCWSTR deps, LPCWSTR user, LPCWSTR disp);
BOOL kex_svc_key_name(const char *disp, char *key, DWORD cb); BOOL kex_svc_display_name(const char *key, char *disp, DWORD cb);
ULONG_PTR KEXAPI kex_OpenServiceA(ULONG_PTR scm, LPCSTR name, DWORD access) { if (is_msiserver_a(name)) return KEX_MSISERVER; return kex_svc_open_a(name); }
ULONG_PTR KEXAPI kex_OpenServiceW(ULONG_PTR scm, LPCWSTR name, DWORD access) { if (is_msiserver_w(name)) return KEX_MSISERVER; return kex_svc_open_w(name); }
static BOOL put_name_w(LPCWSTR v, LPWSTR out, DWORD *cch)
{
    DWORD n = (DWORD)lstrlenW(v);
    if (!cch) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!out || *cch <= n) { *cch = n; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    memcpy(out, v, (n + 1) * sizeof(WCHAR)); *cch = n; return TRUE;
}
static BOOL put_name_a(LPCSTR v, LPSTR out, DWORD *cch)
{
    DWORD n = (DWORD)lstrlenA(v);
    if (!cch) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!out || *cch <= n) { *cch = n; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    lstrcpyA(out, v); *cch = n; return TRUE;
}
static BOOL svc_name_w(BOOL keyname, LPCWSTR in, LPWSTR out, DWORD *cch)
{
    char a[256], r[256]; WCHAR w[256];
    if (!in || !WideCharToMultiByte(CP_ACP, 0, in, -1, a, sizeof a, NULL, NULL)) { KEX_NO_SERVICE(); return FALSE; }
    if (!(keyname ? kex_svc_key_name(a, r, sizeof r) : kex_svc_display_name(a, r, sizeof r))) { KEX_NO_SERVICE(); return FALSE; }
    MultiByteToWideChar(CP_ACP, 0, r, -1, w, 256); return put_name_w(w, out, cch);
}
BOOL KEXAPI kex_GetServiceKeyNameA(ULONG_PTR scm, LPCSTR disp, LPSTR key, DWORD *cch)
{ char r[256]; if (disp && !lstrcmpiA(disp, "Windows Installer")) return put_name_a("MSIServer", key, cch);
  if (kex_svc_key_name(disp, r, sizeof r)) return put_name_a(r, key, cch); KEX_NO_SERVICE(); return FALSE; }
BOOL KEXAPI kex_GetServiceKeyNameW(ULONG_PTR scm, LPCWSTR disp, LPWSTR key, DWORD *cch)
{ char a[64];   /* build 149: not lstrcmpiW - a Windows 98 stub that returns 0 ("equal") for everything */
  if (disp && WideCharToMultiByte(CP_ACP, 0, disp, -1, a, sizeof a, NULL, NULL) && !lstrcmpiA(a, "Windows Installer")) return put_name_w(L"MSIServer", key, cch);
  return svc_name_w(TRUE, disp, key, cch); }
BOOL KEXAPI kex_GetServiceDisplayNameA(ULONG_PTR scm, LPCSTR key, LPSTR disp, DWORD *cch)
{ char r[256]; if (is_msiserver_a(key)) return put_name_a("Windows Installer", disp, cch);
  if (kex_svc_display_name(key, r, sizeof r)) return put_name_a(r, disp, cch); KEX_NO_SERVICE(); return FALSE; }
BOOL KEXAPI kex_GetServiceDisplayNameW(ULONG_PTR scm, LPCWSTR key, LPWSTR disp, DWORD *cch)
{ if (is_msiserver_w(key)) return put_name_w(L"Windows Installer", disp, cch); return svc_name_w(FALSE, key, disp, cch); }
static void msi_status(DWORD *st)   /* SERVICE_STATUS: type, state, accepted, exit, specific exit, checkpoint, wait hint */
{
    st[0] = 0x10 /* SERVICE_WIN32_OWN_PROCESS */; st[1] = g_msi_running ? 4 /* RUNNING */ : 1 /* STOPPED */;
    st[2] = g_msi_running ? 1 /* SERVICE_ACCEPT_STOP */ : 0; st[3] = 0; st[4] = 0; st[5] = 0; st[6] = 0;
}
BOOL KEXAPI kex_QueryServiceStatus(ULONG_PTR h, DWORD *st)
{
    if (kex_svc_is(h)) { if (!st) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; } return kex_svc_status(h, st); }
    if (h != KEX_MSISERVER) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (!st) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    msi_status(st); return TRUE;
}
BOOL KEXAPI kex_QueryServiceStatusEx(ULONG_PTR h, DWORD level, BYTE *buf, DWORD cb, DWORD *need)
{
    if (kex_svc_is(h)) {
        if (level != 0) { SetLastError(ERROR_INVALID_LEVEL); return FALSE; }
        if (need) *need = 36;
        if (!buf || cb < 36) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        DWORD kex_svc_run_pid(const char *name); const char *kex_svc_name(ULONG_PTR h);
        kex_svc_status(h, (DWORD *)buf); ((DWORD *)buf)[7] = kex_svc_run_pid(kex_svc_name(h)) /* process id */; ((DWORD *)buf)[8] = 0; return TRUE;
    }
    if (h != KEX_MSISERVER) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (level != 0 /* SC_STATUS_PROCESS_INFO */) { SetLastError(ERROR_INVALID_LEVEL); return FALSE; }
    if (need) *need = 36;
    if (!buf || cb < 36) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    msi_status((DWORD *)buf); ((DWORD *)buf)[7] = 0 /* process id */; ((DWORD *)buf)[8] = 0 /* flags */;
    return TRUE;
}
BOOL KEXAPI kex_StartServiceW(ULONG_PTR h, DWORD argc, LPCWSTR *argv)
{
    BOOL ok;
    if (kex_svc_start(h, argc, argv, &ok)) return ok;   /* recorded service: runs it (svc_ext.c, svcrun_ext.c) */
    if (h != KEX_MSISERVER) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (g_msi_running) { SetLastError(1056 /* ERROR_SERVICE_ALREADY_RUNNING */); return FALSE; }
    InterlockedExchange(&g_msi_running, 1); return TRUE;
}
BOOL KEXAPI kex_StartServiceA(ULONG_PTR h, DWORD argc, LPCSTR *argv)
{
    LPCWSTR wv[16]; DWORD i, n = argc < 16 ? argc : 16; BOOL r;
    for (i = 0; argv && i < n; i++) {
        int c = argv[i] ? MultiByteToWideChar(CP_ACP, 0, argv[i], -1, NULL, 0) : 0; WCHAR *w = NULL;
        if (c > 0 && (w = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, c * sizeof(WCHAR)))) MultiByteToWideChar(CP_ACP, 0, argv[i], -1, w, c);
        wv[i] = w;
    }
    r = kex_StartServiceW(h, argv ? n : 0, argv ? wv : NULL);
    { DWORD e = GetLastError(); for (i = 0; argv && i < n; i++) if (wv[i]) HeapFree(GetProcessHeap(), 0, (void *)wv[i]); SetLastError(e); }
    return r;
}
BOOL KEXAPI kex_ControlService(ULONG_PTR h, DWORD ctl, DWORD *st)
{
    if (kex_svc_is(h)) {
        const char *kex_svc_name(ULONG_PTR h); BOOL kex_svc_run_stop(const char *name); DWORD kex_svc_run_pid(const char *name);
        const char *n = kex_svc_name(h);
        if (kex_svc_run_pid(n)) {                       /* build 206: started for COM and running (svcrun_ext.c) */
            if (ctl == 1 /* SERVICE_CONTROL_STOP */ && kex_svc_run_stop(n)) { if (st) { kex_svc_status(h, st); st[1] = 3 /* STOP_PENDING */; } return TRUE; }
            if (ctl == 4 /* INTERROGATE */) { if (st) kex_svc_status(h, st); return TRUE; }
            if (st) kex_svc_status(h, st); SetLastError(1052 /* ERROR_INVALID_SERVICE_CONTROL */); return FALSE;
        }
        if (st) kex_svc_status(h, st); SetLastError(1062 /* ERROR_SERVICE_NOT_ACTIVE */); return FALSE;
    }
    if (h != KEX_MSISERVER) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (ctl == 1 /* SERVICE_CONTROL_STOP */) {
        if (!g_msi_running) { if (st) msi_status(st); SetLastError(1062 /* ERROR_SERVICE_NOT_ACTIVE */); return FALSE; }
        InterlockedExchange(&g_msi_running, 0);
    } else if (ctl != 4 /* INTERROGATE */) { if (st) msi_status(st); SetLastError(1052 /* ERROR_INVALID_SERVICE_CONTROL */); return FALSE; }
    if (st) msi_status(st);
    return TRUE;
}
/* QUERY_SERVICE_CONFIGW: type, start, error control, binary path, load order group, tag, dependencies, start name, display */
BOOL KEXAPI kex_QueryServiceConfigW(ULONG_PTR h, BYTE *buf, DWORD cb, DWORD *need)
{
    static const WCHAR path[] = L"C:\\WINDOWS\\SYSTEM\\msiexec.exe /V", disp[] = L"Windows Installer", sys[] = L"LocalSystem";
    DWORD n = 36 + sizeof(path) + 2 * sizeof(WCHAR) + sizeof(sys) + sizeof(disp); BYTE *p; DWORD *c = (DWORD *)buf;
    if (kex_svc_is(h)) { kex_svc_query_config(h, buf, cb, need, TRUE); return GetLastError() == 0; }
    if (h != KEX_MSISERVER) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (need) *need = n;
    if (!buf || cb < n) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    p = buf + 36;
    c[0] = 0x10; c[1] = 3 /* SERVICE_DEMAND_START */; c[2] = 1 /* SERVICE_ERROR_NORMAL */;
    c[3] = (DWORD)(ULONG_PTR)p; memcpy(p, path, sizeof(path)); p += sizeof(path);
    c[4] = (DWORD)(ULONG_PTR)p; *(WCHAR *)p = 0; p += sizeof(WCHAR);
    c[5] = 0;
    c[6] = (DWORD)(ULONG_PTR)p; *(WCHAR *)p = 0; p += sizeof(WCHAR);
    c[7] = (DWORD)(ULONG_PTR)p; memcpy(p, sys, sizeof(sys)); p += sizeof(sys);
    c[8] = (DWORD)(ULONG_PTR)p; memcpy(p, disp, sizeof(disp));
    return TRUE;
}
BOOL KEXAPI kex_ChangeServiceConfigW(ULONG_PTR h, DWORD type, DWORD start, DWORD err, LPCWSTR path, LPCWSTR grp, DWORD *tag,
                                     LPCWSTR deps, LPCWSTR user, LPCWSTR pwd, LPCWSTR disp)
{ if (kex_svc_is(h)) return kex_svc_change_config_w(h, type, start, err, path, grp, tag, deps, user, disp);
  if (h != KEX_MSISERVER) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; } return TRUE; }
/* CloseServiceHandle (build 138): closing KernelEx's placeholder service manager handle (0xCAFE, from OpenSCManager)
 * failed with Windows 98's ERROR_CALL_NOT_IMPLEMENTED stub, and WCF's ServiceManagerHandle.ReleaseHandle throws on
 * that (ServiceModelReg's InfoCard component, probe smrcomp.cs). That handle and the MSIServer handle close. */
BOOL KEXAPI kex_CloseServiceHandle(ULONG_PTR h)
{
    if (h == 0xCAFE || h == KEX_MSISERVER || kex_svc_close(h)) return TRUE;
    SetLastError(ERROR_INVALID_HANDLE); return FALSE;
}

/* LockServiceDatabase / UnlockServiceDatabase / QueryServiceLockStatus (2026-12-20). Windows 98's are stubs
 * (ERROR_CALL_NOT_IMPLEMENTED). AutoHotkey 1.0's A_IsAdmin opens the service manager and tries this lock - only an
 * administrator may take it on NT - so an AutoHotkey launcher set to Windows XP (an Office 2007 disc's Launcher.exe)
 * said "You must be an Administrator". Windows 98 has one user who may do everything (as CheckTokenMembership and
 * IsUserAnAdmin say). The lock is a system-wide named event: a second locker gets ERROR_SERVICE_DATABASE_LOCKED, and
 * it goes away with its process, as on NT. */
#define SCLK_MAGIC 0x4B4C4353UL   /* "SCLK" */
#define SCLK_NAME "KexNG_ServiceDatabaseLock"
typedef struct { DWORD magic; HANDLE ev; } KSCLOCK;
PVOID KEXAPI kex_LockServiceDatabase(ULONG_PTR scm)
{
    KSCLOCK *l; HANDLE ev;
    if (scm != 0xCAFE) { SetLastError(ERROR_INVALID_HANDLE); return NULL; }
    SetLastError(0);
    ev = CreateEventA(NULL, TRUE, FALSE, SCLK_NAME);
    if (!ev) return NULL;
    if (GetLastError() == ERROR_ALREADY_EXISTS) { CloseHandle(ev); SetLastError(1055 /* ERROR_SERVICE_DATABASE_LOCKED */); return NULL; }
    l = (KSCLOCK *)HeapAlloc(GetProcessHeap(), 0, sizeof(*l));
    if (!l) { CloseHandle(ev); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    l->magic = SCLK_MAGIC; l->ev = ev;
    return l;
}
BOOL KEXAPI kex_UnlockServiceDatabase(PVOID lock)
{
    KSCLOCK *l = (KSCLOCK *)lock;
    if (!l || IsBadWritePtr(l, sizeof(*l)) || l->magic != SCLK_MAGIC) { SetLastError(1071 /* ERROR_INVALID_SERVICE_LOCK */); return FALSE; }
    l->magic = 0; CloseHandle(l->ev); HeapFree(GetProcessHeap(), 0, l);
    return TRUE;
}
/* QUERY_SERVICE_LOCK_STATUS: fIsLocked, lpLockOwner, dwLockDuration; the owner's name is not known here (empty) */
static BOOL sclk_status(ULONG_PTR scm, DWORD *st, DWORD cb, DWORD *need)
{
    HANDLE ev; DWORD n = 3 * sizeof(DWORD) + sizeof(WCHAR);
    if (scm != 0xCAFE) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    if (need) *need = n;
    if (!st || cb < n) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    ev = OpenEventA(SYNCHRONIZE, FALSE, SCLK_NAME);
    st[0] = ev != NULL; st[1] = (DWORD)(ULONG_PTR)(st + 3); st[2] = 0; *(WCHAR *)(st + 3) = 0;
    if (ev) CloseHandle(ev);
    return TRUE;
}
BOOL KEXAPI kex_QueryServiceLockStatusA(ULONG_PTR scm, DWORD *st, DWORD cb, DWORD *need) { return sclk_status(scm, st, cb, need); }
BOOL KEXAPI kex_QueryServiceLockStatusW(ULONG_PTR scm, DWORD *st, DWORD cb, DWORD *need) { return sclk_status(scm, st, cb, need); }

/* ---------------------------------------------------------------- event log (build 138)
 * Windows 98 has no event log; its ADVAPI32 RegisterEventSourceW/ReportEventW are stubs. NT programs write their
 * diagnostics there - the .NET runtime puts the message of Environment.FailFast (WPF's Invariant.Assert) into it, and
 * that message was the only description of why a WPF program ended with 0x80131623. Events go into the program's
 * KEXCRASH log (source, type, id, strings) instead; the handle is a placeholder. */
#define KEX_EVENTLOG ((ULONG_PTR)0x45564C47UL)   /* "EVLG" */
ULONG_PTR KEXAPI kex_RegisterEventSourceW(LPCWSTR server, LPCWSTR source) { return KEX_EVENTLOG; }
ULONG_PTR KEXAPI kex_RegisterEventSourceA(LPCSTR server, LPCSTR source) { return KEX_EVENTLOG; }
BOOL KEXAPI kex_DeregisterEventSource(ULONG_PTR h) { if (h == KEX_EVENTLOG) return TRUE; SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
BOOL KEXAPI kex_ReportEventW(ULONG_PTR h, WORD type, WORD cat, DWORD id, PVOID sid, WORD n, DWORD size, LPCWSTR *s, PVOID data)
{
    void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d); void kex_crashlog_text(const char *t);
    char buf[1024]; WORD i;
    if (h != KEX_EVENTLOG) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    kex_crashnote("event log entry (type, category, id, strings)", type, cat, id, n);
    for (i = 0; i < n && s && i < 8; i++)
        if (s[i] && WideCharToMultiByte(CP_ACP, 0, s[i], -1, buf, sizeof(buf) - 1, NULL, NULL)) { buf[sizeof(buf) - 1] = 0; kex_crashlog_text(buf); }
    return TRUE;
}
BOOL KEXAPI kex_ReportEventA(ULONG_PTR h, WORD type, WORD cat, DWORD id, PVOID sid, WORD n, DWORD size, LPCSTR *s, PVOID data)
{
    void kex_crashnote(const char *what, DWORD a, DWORD b, DWORD c, DWORD d); void kex_crashlog_text(const char *t);
    WORD i;
    if (h != KEX_EVENTLOG) { SetLastError(ERROR_INVALID_HANDLE); return FALSE; }
    kex_crashnote("event log entry (type, category, id, strings)", type, cat, id, n);
    for (i = 0; i < n && s && i < 8; i++) if (s[i]) kex_crashlog_text(s[i]);
    return TRUE;
}

/* build 149: SaferiIsExecutableFileType (ADVAPI32, XP+): is this file of an executable type? Java 8u513's awt.dll imports
 * it statically ("AWT.DLL is linked to missing export ADVAPI32.DLL:SaferiIsExecutableFileType" - every Swing/AWT program
 * stopped). Answer from Windows' default SAFER list of executable extensions (the policy value ExecutableTypes). */
BOOL KEXAPI kex_SaferiIsExecutableFileType(LPCWSTR path, BOOLEAN from_shell)
{
    static const char *const types[] = { "ADE", "ADP", "BAS", "BAT", "CHM", "CMD", "COM", "CPL", "CRT", "EXE", "HLP", "HTA",
        "INF", "INS", "ISP", "LNK", "MDB", "MDE", "MSC", "MSI", "MSP", "MST", "OCX", "PCD", "PIF", "REG", "SCR", "SHS", "URL",
        "VB", "WSC", NULL };
    const WCHAR *dot = NULL, *p; char ext[8]; int i;
    (void)from_shell;
    if (!path) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    for (p = path; *p; p++) { if (*p == L'.') dot = p; else if (*p == L'\\' || *p == L'/') dot = NULL; }
    if (!dot) return FALSE;
    for (i = 0; dot[1 + i] && i < 7; i++) { WCHAR c = dot[1 + i]; if (c >= L'a' && c <= L'z') c -= 32; if (c > 127) return FALSE; ext[i] = (char)c; }
    if (dot[1 + i]) return FALSE;
    ext[i] = 0;
    for (i = 0; types[i]; i++) if (!lstrcmpA(types[i], ext)) return TRUE;
    return FALSE;
}
