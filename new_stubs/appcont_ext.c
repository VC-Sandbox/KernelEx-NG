/*
 * appcont_ext.c - KernelEx-NG build 216: AppContainers.
 *
 * Microsoft Edge runs its page processes in an AppContainer; while kexnt refused to make one it never started any
 * (blank pages). The container itself is in kexnt's token layer (token_ext.c lowbox(): package and capability SIDs, low
 * integrity, the extra pass of the access check); this file has the functions around it. As on Windows:
 *   - package SID   S-1-15-2-<first 7 DWORDs of SHA-256 of the lower-case UTF-16 name> (checked against the published SID
 *                   of microsoft.microsoftedge_8wekyb3d8bbwe)
 *   - a profile is recorded under HKCU\...\AppContainer\Mappings\<SID>; making it twice gives ERROR_ALREADY_EXISTS.
 * Not there: the profile's own folder and registry hive, a separate object namespace, and - because FAT keeps no
 * descriptors - telling user folders from program folders for reading. With KexNG\SandboxEnforce=0 there are no tokens
 * and the functions refuse.
 */
#include "kexnt_common.h"

void kex_sha256(const void *p, DWORD n, BYTE *out);                         /* authsha2_ext.c */
int kex_tok_on(void);                                                        /* token_ext.c */
BOOL kex_tok_lowbox(HANDLE tok, const void *sid, DWORD n, const SID_AND_ATTRIBUTES *caps, PHANDLE out);
#define E_ARG   ((HRESULT)0x80070057L)
#define E_MEM   ((HRESULT)0x8007000EL)
#define E_UNSUP ((HRESULT)0x80070032L)                                       /* ERROR_NOT_SUPPORTED */
#define MAPKEY "Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppContainer\\Mappings\\"

static int name_hash(PCWSTR name, DWORD *h)        /* 0 = not a valid name (1 to 64 characters) */
{
    WCHAR w[65]; int n;
    if (!name || IsBadReadPtr(name, 2)) return 0;
    for (n = 0; name[n]; n++) { if (n >= 64) return 0; w[n] = name[n] >= 'A' && name[n] <= 'Z' ? (WCHAR)(name[n] + 32) : name[n]; }
    if (!n) return 0;
    kex_sha256(w, n * sizeof(WCHAR), (BYTE *)h);
    return 1;
}
static PSID mk(const DWORD *sub, int n)            /* freed by FreeSid: process heap, as AllocateAndInitializeSid's */
{
    BYTE *s = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, 8 + 4 * n);
    if (s) { s[0] = 1; s[1] = (BYTE)n; s[7] = 15; memcpy(s + 8, sub, 4 * n); }
    return s;
}
static BOOL is_pkg(const void *p, int n)
{
    const BYTE *s = (const BYTE *)p;
    return s && !IsBadReadPtr(s, 8 + 4 * n) && s[0] == 1 && s[1] == n && s[7] == 15 && *(const DWORD *)(s + 8) == 2;
}
static void map_key(const BYTE *sid, char *out)
{
    int i;
    lstrcpyA(out, MAPKEY "S-1-15");
    for (i = 0; i < sid[1]; i++) {
        char t[12]; DWORD v = ((const DWORD *)(sid + 8))[i]; int k = 11;
        t[k] = 0; do { t[--k] = (char)('0' + v % 10); v /= 10; } while (v);
        lstrcatA(out, "-"); lstrcatA(out, t + k);
    }
}

HRESULT KEXAPI kex_DeriveAppContainerSidFromAppContainerName(PCWSTR name, PSID *sid)
{
    DWORD h[9];
    if (!sid) return E_ARG;
    *sid = NULL;
    if (!kex_tok_on()) return E_UNSUP;
    if (!name_hash(name, h + 1)) return E_ARG;
    h[0] = 2;
    return (*sid = mk(h, 8)) ? S_OK : E_MEM;
}
/* a container inside a container: the parent's SID and 4 more DWORDs from the name's hash (that these are the first four
 * is an assumption: no published pair was at hand to check it) */
HRESULT KEXAPI kex_DeriveRestrictedAppContainerSidFromAppContainerSidAndRestrictedName(PSID parent, PCWSTR name, PSID *sid)
{
    DWORD h[8], d[12];
    if (!sid) return E_ARG;
    *sid = NULL;
    if (!kex_tok_on()) return E_UNSUP;
    if (!is_pkg(parent, 8) || !name_hash(name, h)) return E_ARG;
    memcpy(d, (const BYTE *)parent + 8, 32); memcpy(d + 8, h, 16);
    return (*sid = mk(d, 12)) ? S_OK : E_MEM;
}
HRESULT KEXAPI kex_CreateAppContainerProfile(PCWSTR name, PCWSTR display, PCWSTR desc, PSID_AND_ATTRIBUTES caps, DWORD ncaps, PSID *sid)
{
    char key[400], a[260]; HKEY k; DWORD disp = 0; LONG e; HRESULT r;
    (void)caps; (void)ncaps;
    if (!display || !desc) return E_ARG;
    if (FAILED(r = kex_DeriveAppContainerSidFromAppContainerName(name, sid))) return r;
    map_key((const BYTE *)*sid, key);
    e = RegCreateKeyExA(HKEY_CURRENT_USER, key, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, &disp);
    if (e == ERROR_SUCCESS) {
        if (disp == REG_CREATED_NEW_KEY) {
            static const char *const vn[] = { "Moniker", "DisplayName", "Description" }; PCWSTR v[3]; int i;
            v[0] = name; v[1] = display; v[2] = desc;
            for (i = 0; i < 3; i++)
                if (WideCharToMultiByte(CP_ACP, 0, v[i], -1, a, sizeof(a), NULL, NULL))
                    RegSetValueExA(k, vn[i], 0, REG_SZ, (BYTE *)a, lstrlenA(a) + 1);
        }
        RegCloseKey(k);
        if (disp == REG_CREATED_NEW_KEY) return S_OK;
        e = ERROR_ALREADY_EXISTS;
    }
    HeapFree(GetProcessHeap(), 0, *sid); *sid = NULL;
    return HRESULT_FROM_WIN32((DWORD)e);
}
HRESULT KEXAPI kex_DeleteAppContainerProfile(PCWSTR name)
{
    PSID s; char key[400]; HRESULT r = kex_DeriveAppContainerSidFromAppContainerName(name, &s);
    if (FAILED(r)) return r;
    map_key((const BYTE *)s, key); RegDeleteKeyA(HKEY_CURRENT_USER, key); HeapFree(GetProcessHeap(), 0, s);
    return S_OK;
}
/* KERNELBASE: gives the system a name for a container SID; only the SID counts here */
HRESULT KEXAPI kex_AppContainerRegisterSid(PSID sid, PCWSTR moniker, PCWSTR display)
{
    (void)display;
    if (!kex_tok_on()) return E_UNSUP;
    return moniker && (is_pkg(sid, 8) || is_pkg(sid, 12)) ? S_OK : E_ARG;
}
HRESULT KEXAPI kex_AppContainerUnregisterSid(PSID sid)
{
    if (!kex_tok_on()) return E_UNSUP;
    return is_pkg(sid, 8) || is_pkg(sid, 12) ? S_OK : E_ARG;
}
typedef struct { PSID sid; PSID_AND_ATTRIBUTES caps; DWORD ncaps, res; } SECCAPS_;
BOOL KEXAPI kex_CreateAppContainerToken(HANDLE tok, const SECCAPS_ *sc, PHANDLE out)
{
    if (!sc || IsBadReadPtr(sc, sizeof(*sc))) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!kex_tok_on()) { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
    return kex_tok_lowbox(tok, sc->sid, sc->ncaps, sc->caps, out);
}
