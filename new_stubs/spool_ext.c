/*
 * spool_ext.c - the local print server for modern programs (build 143).
 *
 * .NET 3.0's System.Printing (LocalPrintServer, PrintServer) opens the local print server with OpenPrinterW(NULL) as
 * Windows NT allows. Windows 98's WINSPOOL has no print-server handle: probes/prtsrv.c measured OpenPrinterA(NULL) and
 * OpenPrinterW(NULL) -> FALSE, error 87 with every PRINTER_DEFAULTS -> PrintServerException "The parameter is incorrect".
 *
 *   OpenPrinterW   NULL or empty name -> a handle for the local print server (kexnt's own value); others unchanged
 *   ClosePrinter   that handle -> TRUE; others unchanged
 *   EnumPrintersW  EnumPrintersA (same flags and name in ANSI) converted here: levels 1, 2, 5, and 4 (which Windows
 *                  98 refuses, error 50) built from level 2. NT's size rules: too small -> ERROR_INSUFFICIENT_BUFFER
 *                  with the size; no printers -> TRUE, 0 bytes. (kexbasen's version answered the size query with
 *                  error 87 when a printer exists - its HeapFree(NULL) - and with 4294967212 bytes when none does.)
 * Programs built for Windows 9x never reach these (gate_ext.c).
 */
#include "kexnt_common.h"

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

typedef BOOL (WINAPI *T_OPW)(LPWSTR, LPHANDLE, LPVOID);
typedef BOOL (WINAPI *T_CP)(HANDLE);
typedef BOOL (WINAPI *T_EPA)(DWORD, LPSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);

static const char g_server_tag[] = "kexnt local print server";
#define SERVER_HANDLE ((HANDLE)(void *)g_server_tag)

static FARPROC prev(const char *name) { return kex_prev_impl("WINSPOOL.DRV", name); }

BOOL KEXAPI kex_OpenPrinterW(LPWSTR name, LPHANDLE ph, LPVOID defaults)
{
    T_OPW f;
    if (!name || !*name) {
        if (!ph) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
        *ph = SERVER_HANDLE;
        kex_trace("spool OpenPrinterW(NULL) -> server handle", 0, 0, 0, 0);
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    f = (T_OPW)(void *)prev("OpenPrinterW");
    if (!f || (void *)f == (void *)kex_OpenPrinterW) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(name, ph, defaults);
}

BOOL KEXAPI kex_ClosePrinter(HANDLE h)
{
    T_CP f;
    if (h == SERVER_HANDLE) return TRUE;
    f = (T_CP)(void *)prev("ClosePrinter");
    if (!f || (void *)f == (void *)kex_ClosePrinter) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    return f(h);
}

/* Strings, as DWORD indexes into PRINTER_INFO_n (A and W have the same layout; pointers become W strings). */
static const BYTE str1[] = {1, 2, 3, 0}, str2[] = {0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 0}, str5[] = {0, 1, 0};
static const DWORD pi_size[] = {0, 16, 84, 0, 12, 20};
#define DM_FORM_A  ((DWORD)FIELD_OFFSET(DEVMODEA, dmFormName))
#define DM_FORM_W  ((DWORD)FIELD_OFFSET(DEVMODEW, dmFormName))
#define DM_AFTER_A ((DWORD)FIELD_OFFSET(DEVMODEA, dmLogPixels))
#define DM_AFTER_W ((DWORD)FIELD_OFFSET(DEVMODEW, dmLogPixels))

static DWORD dm_w_size(const BYTE *dm)
{
    const DEVMODEA *a = (const DEVMODEA *)dm;
    return a->dmSize + CCHDEVICENAME + (a->dmSize > DM_FORM_A ? CCHFORMNAME : 0) + a->dmDriverExtra;
}

static void dm_a_to_w(const BYTE *dm, BYTE *w)
{
    const DEVMODEA *a = (const DEVMODEA *)dm;
    DWORD size = a->dmSize, wsize, body = FIELD_OFFSET(DEVMODEA, dmSpecVersion);   /* 32 */
    MultiByteToWideChar(CP_ACP, 0, (LPCSTR)a->dmDeviceName, CCHDEVICENAME, (LPWSTR)w, CCHDEVICENAME);
    if (size <= DM_FORM_A) {
        memcpy(w + FIELD_OFFSET(DEVMODEW, dmSpecVersion), dm + body, size - body);
        wsize = size + CCHDEVICENAME;
    } else {
        memcpy(w + FIELD_OFFSET(DEVMODEW, dmSpecVersion), dm + body, DM_FORM_A - body);
        MultiByteToWideChar(CP_ACP, 0, (LPCSTR)(dm + DM_FORM_A), CCHFORMNAME, (LPWSTR)(w + DM_FORM_W), CCHFORMNAME);
        if (size > DM_AFTER_A) memcpy(w + DM_AFTER_W, dm + DM_AFTER_A, size - DM_AFTER_A);
        wsize = size + CCHDEVICENAME + CCHFORMNAME;
    }
    ((DEVMODEW *)w)->dmSize = (WORD)wsize;
    memcpy(w + wsize, dm + size, a->dmDriverExtra);
}

static DWORD a_wlen(const char *a) { return a ? (DWORD)MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0) : 0; }

/* Converts n PRINTER_INFO_<alevel>A to level <level> W (4 from 2) into out (NULL: size only). Returns bytes needed. */
static DWORD conv(DWORD level, const BYTE *in, DWORD n, BYTE *out)
{
    DWORD alevel = level == 4 ? 2 : level, sz = pi_size[level], asz = pi_size[alevel], i, tail = n * sz;
    const BYTE *strs = level == 1 ? str1 : level == 5 ? str5 : str2;
    for (i = 0; i < n; i++) {
        const DWORD *ai = (const DWORD *)(in + i * asz);
        DWORD *wi = out ? (DWORD *)(out + i * sz) : NULL;
        const BYTE *k;
        if (level == 4) {
            static const BYTE map4[] = {1, 0};   /* PRINTER_INFO_4: pPrinterName, pServerName <- PRINTER_INFO_2 */
            int j;
            if (wi) { wi[2] = ai[13]; }         /* Attributes */
            for (j = 0; j < 2; j++) {
                const char *a = (const char *)ai[map4[j]]; DWORD l = a_wlen(a);
                if (wi) wi[j] = a ? (DWORD)(out + tail) : 0;
                if (wi && a) MultiByteToWideChar(CP_ACP, 0, a, -1, (LPWSTR)(out + tail), l);
                tail += l * 2;
            }
            continue;
        }
        if (wi) memcpy(wi, ai, sz);
        k = strs;
        do {
            const char *a = (const char *)ai[*k]; DWORD l = a_wlen(a);
            if (wi) wi[*k] = a ? (DWORD)(out + tail) : 0;
            if (wi && a) MultiByteToWideChar(CP_ACP, 0, a, -1, (LPWSTR)(out + tail), l);
            tail += l * 2;
            k++;
        } while (*k);
        if (level == 2) {
            const BYTE *dm = (const BYTE *)ai[7];
            tail = (tail + 3) & ~3UL;
            if (wi) { wi[7] = dm ? (DWORD)(out + tail) : 0; wi[12] = 0; }   /* no security descriptor on 98 */
            if (dm) { if (out) dm_a_to_w(dm, out + tail); tail += (dm_w_size(dm) + 3) & ~3UL; }
        }
    }
    return tail;
}

static BOOL enum_w(DWORD flags, LPWSTR name, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    T_EPA a = (T_EPA)(void *)kex_sysproc("WINSPOOL.DRV", "EnumPrintersA");
    char an[MAX_PATH]; DWORD na = 0, nr = 0, alevel = level == 4 ? 2 : level, wn;
    BYTE *ab = NULL; BOOL ok;
    if (level > 5 || !pi_size[level]) { SetLastError(ERROR_INVALID_LEVEL); return FALSE; }
    if (!a) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    an[0] = 0;
    if (name && *name && !WideCharToMultiByte(CP_ACP, 0, name, -1, an, sizeof an, NULL, NULL)) an[0] = 0;
    kex_trace(an[0] ? an : "spool EnumPrintersW name NULL", flags, level, 0, 0);
    for (;;) {                                   /* printers may be added between the two calls */
        ok = a(flags, an[0] ? an : NULL, alevel, ab, na, &na, &nr);
        if (ok || GetLastError() != ERROR_INSUFFICIENT_BUFFER || !na) break;
        if (ab) HeapFree(GetProcessHeap(), 0, ab);
        ab = (BYTE *)HeapAlloc(GetProcessHeap(), 0, na);
        if (!ab) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (!ok) { DWORD le = GetLastError(); if (ab) HeapFree(GetProcessHeap(), 0, ab); SetLastError(le); return FALSE; }
    if (!ab) nr = 0;                             /* 0 bytes: no printers */
    wn = conv(level, ab, nr, NULL);
    if (need) *need = wn;
    if (!buf || cb < wn) {
        if (ret) *ret = 0;
        if (ab) HeapFree(GetProcessHeap(), 0, ab);
        if (!wn) { SetLastError(ERROR_SUCCESS); return TRUE; }
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    conv(level, ab, nr, buf);
    if (ret) *ret = nr;
    if (ab) HeapFree(GetProcessHeap(), 0, ab);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

BOOL KEXAPI kex_EnumPrintersW(DWORD flags, LPWSTR name, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    BOOL r = enum_w(flags, name, level, buf, cb, need, ret);
    DWORD le = GetLastError();
    kex_trace("spool EnumPrintersW flags/level/cb/ok+err", flags, level, cb, ((DWORD)r << 16) | (le & 0xFFFF));
    SetLastError(le);
    return r;
}
