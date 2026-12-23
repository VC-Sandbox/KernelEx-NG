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
 *
 * build NEXT: what Office 2010 prints with. KernelEx sent these to unicows or to nothing (error 120/124), so Word had "no printer
 * installed". All are Windows 98's ANSI calls converted here with NT's size rules:
 *   GetDefaultPrinterA/W, SetDefaultPrinterA/W   (also as WINSPOOL ordinals 201-204, Windows XP's numbers)
 *   GetPrinterW 1, 2, 4-9; GetPrinterDriverW 1-3; GetPrinterDataW/ExW; EnumJobsW, GetJobW; EnumPortsW
 *   DocumentPropertiesW, DeviceCapabilitiesW, IsValidDevmodeA/W
 *   HKCU\...\Windows NT\CurrentVersion\Devices, PrinterPorts and Windows: brought up to date when a program opens them
 *   SPOOL(): Windows 98's WINSPOOL refuses (error 87) a call made while another thread of the process is in one: repeated
 *   dmDeviceName: the printer's name, as on NT, where Windows 98 has the driver's; OpenPrinterW: 1801 for an unknown name
 * Programs built for Windows 9x never reach these (gate_ext.c).
 */
#include "kexnt_common.h"

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

typedef BOOL (WINAPI *T_OPW)(LPWSTR, LPHANDLE, LPVOID);
typedef BOOL (WINAPI *T_CP)(HANDLE);
typedef BOOL (WINAPI *T_EPA)(DWORD, LPSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);

#ifndef PRINTER_ENUM_LOCAL                                    /* winspool.h (not included: it declares these calls) */
#define PRINTER_ENUM_DEFAULT 1
#define PRINTER_ENUM_LOCAL   2
#endif
static const char g_server_tag[] = "kexnt local print server";
#define SERVER_HANDLE ((HANDLE)(void *)g_server_tag)

static FARPROC prev(const char *name) { return kex_prev_impl("WINSPOOL.DRV", name); }

/* build NEXT: Windows 98's WINSPOOL does one call at a time per process: while a thread waits for the spooler, every call of
 * another thread fails with ERROR_INVALID_PARAMETER (a "busy" flag, not a lock). NT's spooler calls can overlap, and Word
 * 2010's File > Print does it: a background thread lists the printers while the main thread asks about the default one; the
 * list failed with error 87 and the page said "No Printers Installed" for good. So a call that failed with 87 is repeated
 * while the spooler is busy (asked with a size query that cannot fail with 87 otherwise), 5 s at most, and a few times more
 * in case another thread was faster; a real 87 comes back after about 0.1 s. The refused call may leave an old size in
 * *need, so the size of the buffer passed is kept apart from it. Never a lock: WINSPOOL dispatches window messages while it
 * waits. */
static BOOL again(int *tries)
{
    T_EPA f; DWORD t0 = GetTickCount(), n, k; BOOL busy = FALSE;
    if (GetLastError() != ERROR_INVALID_PARAMETER || ++*tries > 20) return FALSE;
    f = (T_EPA)(void *)kex_sysproc("WINSPOOL.DRV", "EnumPrintersA");
    for (;;) {
        Sleep(busy ? 10 : *tries / 2);
        n = k = 0;
        SetLastError(ERROR_SUCCESS);
        if (!f || f(PRINTER_ENUM_LOCAL, NULL, 1, NULL, 0, &n, &k) || GetLastError() != ERROR_INVALID_PARAMETER) break;
        busy = TRUE;
        if (GetTickCount() - t0 > 5000) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    if (busy) *tries = 1;
    if (*tries == 1) kex_trace("spool: WINSPOOL busy with another thread - call repeated", GetTickCount() - t0, busy, 0, 0);
    SetLastError(ERROR_INVALID_PARAMETER);
    return TRUE;
}
#define SPOOL(r, call, failed) do { int t_ = 0; do { SetLastError(ERROR_SUCCESS); r = call; } while ((failed) && again(&t_)); } while (0)

/* Windows 98 says ERROR_INVALID_PARAMETER for a name it does not know, too: look the name up instead of repeating the call.
 * Names with a backslash or comma (a network path, "name,job") are left to Windows. */
static BOOL list5(DWORD flags, BYTE **b, DWORD *k);
static BOOL unknown_printer(LPCWSTR name)
{
    char a[MAX_PATH]; BYTE *b; DWORD k, i; int j; BOOL found = FALSE;
    if (!WideCharToMultiByte(CP_ACP, 0, name, -1, a, sizeof a, NULL, NULL)) return FALSE;
    for (j = 0; name[j]; j++) if (name[j] == '\\' || name[j] == ',') return FALSE;
    if (!list5(PRINTER_ENUM_LOCAL, &b, &k)) return FALSE;
    for (i = 0; i < k && !found; i++) found = !lstrcmpiA(((LPSTR *)(b + i * 20))[0], a);
    if (b) HeapFree(GetProcessHeap(), 0, b);
    return !found;
}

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
    {
        BOOL r; int t = 0;
        do {
            SetLastError(ERROR_SUCCESS);
            r = f(name, ph, defaults);
            if (!r && !t && GetLastError() == ERROR_INVALID_PARAMETER && unknown_printer(name)) { SetLastError(ERROR_INVALID_PRINTER_NAME); return FALSE; }
        } while (!r && again(&t));
        if (!r && ph && GetLastError() == ERROR_INVALID_PARAMETER) SetLastError(ERROR_INVALID_PRINTER_NAME);   /* NT's error */
        return r;
    }
}

BOOL KEXAPI kex_ClosePrinter(HANDLE h)
{
    T_CP f;
    if (h == SERVER_HANDLE) return TRUE;
    f = (T_CP)(void *)prev("ClosePrinter");
    if (!f || (void *)f == (void *)kex_ClosePrinter) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    { BOOL r; SPOOL(r, f(h), !r); return r; }
}

/* The layouts of the spooler's structures. A and W have the same layout; strings become W strings. str: indexes of the
 * string members (DWORDs; 0xFF ends the list), dm / sd / multi: index of the DEVMODE, of the security descriptor (always
 * NULL on 98) and of a double-NUL terminated list of strings (0xFF: none). */
typedef struct { WORD size; BYTE dm, sd, multi, str[12]; } LAYOUT;
#define NO 0xFF
static const LAYOUT l_printer[] = {
    {0, NO, NO, NO, {NO}}, {16, NO, NO, NO, {1, 2, 3, NO}}, {84, 7, 12, NO, {0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, NO}},
    {0, NO, NO, NO, {NO}}, {12, NO, NO, NO, {0, 1, NO}}, {20, NO, NO, NO, {0, 1, NO}} };
static const LAYOUT l_driver[] = {
    {0, NO, NO, NO, {NO}}, {4, NO, NO, NO, {0, NO}}, {24, NO, NO, NO, {1, 2, 3, 4, 5, NO}}, {40, NO, NO, 7, {1, 2, 3, 4, 5, 6, 8, 9, NO}} };
static const LAYOUT l_job[] = {
    {0, NO, NO, NO, {NO}}, {64, NO, NO, NO, {1, 2, 3, 4, 5, 6, NO}}, {104, 10, 12, NO, {1, 2, 3, 4, 5, 6, 7, 8, 9, 11, NO}} };
static const LAYOUT l_port[] = { {0, NO, NO, NO, {NO}}, {4, NO, NO, NO, {0, NO}}, {20, NO, NO, NO, {0, 1, 2, NO}} };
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

/* dmDeviceName: NT has the printer's name there (31 characters), Windows 98 the driver's. The common print dialog looks the
 * printer up by it: with a printer that is not called like its driver, OneNote's dialog chose another printer or said "The
 * printer could not be found". The way back needs nothing: Windows 98's drivers (UNIDRV, PSCRIPT) do not look at the name
 * (probes/prndm.c: landscape and every private byte answered alike with the driver's, the printer's and a foreign name, in
 * DocumentProperties, CreateDC, CreateIC, ResetDC), so DEVMODEs saved in documents work too, whoever's name they carry. */
void kex_dm_name(void *dm, const void *printer, BOOL wide)
{
    if (!dm || !printer) return;
    ZeroMemory(dm, wide ? CCHDEVICENAME * 2 : CCHDEVICENAME);
    if (!wide) lstrcpynA((LPSTR)dm, (LPCSTR)printer, CCHDEVICENAME);
    else { int i; for (i = 0; i < CCHDEVICENAME - 1 && ((LPCWSTR)printer)[i]; i++) ((LPWSTR)dm)[i] = ((LPCWSTR)printer)[i]; }   /* lstrcpynW does nothing on 98 */
}
static void dm_name_w(void *dm, LPCSTR printer)
{
    WCHAR w[MAX_PATH];
    if (printer && MultiByteToWideChar(CP_ACP, 0, printer, -1, w, MAX_PATH)) kex_dm_name(dm, w, TRUE);
}

static DWORD a_wlen(const char *a) { return a ? (DWORD)MultiByteToWideChar(CP_ACP, 0, a, -1, NULL, 0) : 0; }

/* Converts n structures of layout l from A to W into out (NULL: size only). Returns the bytes needed. */
static DWORD conv_l(const LAYOUT *l, const BYTE *in, DWORD n, BYTE *out)
{
    DWORD sz = l->size, i, tail = n * sz;
    for (i = 0; i < n; i++) {
        const DWORD *ai = (const DWORD *)(in + i * sz);
        DWORD *wi = out ? (DWORD *)(out + i * sz) : NULL;
        const BYTE *k;
        if (wi) memcpy(wi, ai, sz);
        for (k = l->str; *k != NO; k++) {
            const char *a = (const char *)ai[*k]; DWORD len = a_wlen(a);
            if (wi) wi[*k] = a ? (DWORD)(out + tail) : 0;
            if (wi && a) MultiByteToWideChar(CP_ACP, 0, a, -1, (LPWSTR)(out + tail), len);
            tail += len * 2;
        }
        if (l->multi != NO) {
            const char *a = (const char *)ai[l->multi]; DWORD al = 0, len;
            if (a) {
                while (a[al]) al += lstrlenA(a + al) + 1;
                al += al ? 1 : 2;                                       /* the closing NUL (an empty list: two) */
                len = al == 2 && !a[0] ? 2 : (DWORD)MultiByteToWideChar(CP_ACP, 0, a, al, NULL, 0);
                if (wi) { wi[l->multi] = (DWORD)(out + tail);
                          if (a[0]) MultiByteToWideChar(CP_ACP, 0, a, al, (LPWSTR)(out + tail), len); else memset(out + tail, 0, 4); }
                tail += len * 2;
            }
        }
        if (l->dm != NO) {
            const BYTE *dm = (const BYTE *)ai[l->dm];
            tail = (tail + 3) & ~3UL;
            if (wi) wi[l->dm] = dm ? (DWORD)(out + tail) : 0;
            if (dm) { if (out) { dm_a_to_w(dm, out + tail); if (l->str[0] != NO) dm_name_w(out + tail, (const char *)ai[1]); } tail += (dm_w_size(dm) + 3) & ~3UL; }
        }
        if (l->sd != NO && wi) wi[l->sd] = 0;                           /* no security descriptor on 98 */
    }
    return tail;
}

/* Converts n PRINTER_INFO_<level>A (level 4: PRINTER_INFO_2A) to PRINTER_INFO_<level>W. Returns bytes needed. */
static DWORD conv(DWORD level, const BYTE *in, DWORD n, BYTE *out)
{
    static const BYTE map4[] = {1, 0};                /* PRINTER_INFO_4: pPrinterName, pServerName <- PRINTER_INFO_2 */
    DWORD i, tail = n * 12;
    if (level != 4) return conv_l(&l_printer[level], in, n, out);
    for (i = 0; i < n; i++) {
        const DWORD *ai = (const DWORD *)(in + i * 84);
        DWORD *wi = out ? (DWORD *)(out + i * 12) : NULL;
        int j;
        if (wi) wi[2] = ai[13];                                         /* Attributes */
        for (j = 0; j < 2; j++) {
            const char *a = (const char *)ai[map4[j]]; DWORD l = a_wlen(a);
            if (wi) wi[j] = a ? (DWORD)(out + tail) : 0;
            if (wi && a) MultiByteToWideChar(CP_ACP, 0, a, -1, (LPWSTR)(out + tail), l);
            tail += l * 2;
        }
    }
    return tail;
}

static BOOL enum_w(DWORD flags, LPWSTR name, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    T_EPA a = (T_EPA)(void *)kex_sysproc("WINSPOOL.DRV", "EnumPrintersA");
    char an[MAX_PATH]; DWORD na = 0, room = 0, nr = 0, alevel = level == 4 ? 2 : level, wn;
    BYTE *ab = NULL; BOOL ok;
    if (level > 5 || !l_printer[level].size) { SetLastError(ERROR_INVALID_LEVEL); return FALSE; }
    if (!a) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    an[0] = 0;
    if (name && *name && !WideCharToMultiByte(CP_ACP, 0, name, -1, an, sizeof an, NULL, NULL)) an[0] = 0;
    kex_trace(an[0] ? an : "spool EnumPrintersW name NULL", flags, level, 0, 0);
    for (;;) {                                   /* printers may be added between the two calls */
        SPOOL(ok, a(flags, an[0] ? an : NULL, alevel, ab, room, &na, &nr), !ok);
        if (ok || GetLastError() != ERROR_INSUFFICIENT_BUFFER || !na) break;
        if (ab) HeapFree(GetProcessHeap(), 0, ab);
        ab = (BYTE *)HeapAlloc(GetProcessHeap(), 0, room = na);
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

/* build NEXT: the calls Office 2010 makes before it believes in a printer. Measured on build 215 with a working PostScript
 * printer (probes/prnw.c): GetDefaultPrinterW failed with error 124 (kexbasen's version), GetPrinterW, GetPrinterDriverW,
 * EnumJobsW with error 120 (Windows 98's stubs), GetPrinterDataW "succeeded" with nothing, and Windows XP's WINSPOOL
 * ordinals 203 / 204 (GetDefaultPrinterW / SetDefaultPrinterW, imported by number by Word and OneNote) were Windows 98's
 * StartPagePrinter / WaitForPrinterChange. All are built here from Windows 98's own A calls. */

static BYTE *alloc(DWORD n) { return (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, n); }
static void release(void *p) { DWORD le = GetLastError(); if (p) HeapFree(GetProcessHeap(), 0, p); SetLastError(le); }

static char *w2a(LPCWSTR w, char *buf, int cap)
{
    if (!w) return NULL;
    buf[0] = 0;
    if (!WideCharToMultiByte(CP_ACP, 0, w, -1, buf, cap, NULL, NULL)) buf[cap - 1] = 0;
    return buf;
}

/* n A structures in ab -> the caller's W buffer, with NT's size rules. Frees ab. */
static BOOL deliver(const LAYOUT *l, BYTE *ab, DWORD n, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    DWORD wn = ab ? conv_l(l, ab, n, NULL) : 0;
    if (need) *need = wn;
    if (ret) *ret = 0;
    if (wn && (!buf || cb < wn)) { release(ab); SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (wn) conv_l(l, ab, n, buf);
    if (ret) *ret = n;
    release(ab);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

typedef BOOL (WINAPI *T_GPA)(HANDLE, DWORD, LPBYTE, DWORD, LPDWORD);
typedef BOOL (WINAPI *T_SPA)(HANDLE, DWORD, LPBYTE, DWORD);
typedef BOOL (WINAPI *T_OPA)(LPSTR, LPHANDLE, LPVOID);

static BYTE *get_printer_a(HANDLE h, DWORD level)
{
    T_GPA f = (T_GPA)(void *)kex_sysproc("WINSPOOL.DRV", "GetPrinterA");
    BYTE *b = NULL; DWORD n = 0, room = 0; BOOL ok; int t;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return NULL; }
    for (t = 0; t < 4; t++) {
        SPOOL(ok, f(h, level, b, room, &n), !ok);
        if (ok && b) return b;
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || !n) break;
        release(b);
        if (!(b = alloc(room = n))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    }
    release(b);
    return NULL;
}

/* Levels 1, 2, 4 and 5 as in EnumPrintersW, 6 (status), 7 (directory: not published), 8 and 9 (default DEVMODE). Level 3
 * is the security descriptor, which Windows 98 does not have. */
static BOOL get_printer_w(HANDLE h, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need)
{
    static const LAYOUT l_dm = {4, 0, NO, NO, {NO}};
    DWORD alevel = level == 1 || level == 5 ? level : 2, wn; BYTE *b, *one; BOOL ok;
    if (need) *need = 0;
    if (h == SERVER_HANDLE) { SetLastError(level == 3 ? ERROR_CALL_NOT_IMPLEMENTED : ERROR_INVALID_LEVEL); return FALSE; }
    if (level == 3) { SetLastError(ERROR_NOT_SUPPORTED); return FALSE; }
    if (!level || level > 9) { SetLastError(ERROR_INVALID_LEVEL); return FALSE; }
    if (!(b = get_printer_a(h, alevel))) return FALSE;
    if (level == 6 || level == 7) {
        DWORD v[2]; wn = level == 6 ? 4 : 8;
        v[0] = level == 6 ? ((DWORD *)b)[18] : 0; v[1] = 4;   /* DSPRINT_UNPUBLISH */
        release(b);
        if (need) *need = wn;
        if (!buf || cb < wn) { SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(buf, v, wn);
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    if (level >= 8) {
        if (!(one = alloc(4))) { release(b); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        *(DWORD *)one = ((DWORD *)b)[7];
        ok = deliver(&l_dm, one, 1, buf, cb, need, NULL);
        if (ok) dm_name_w(*(void **)buf, (LPCSTR)((DWORD *)b)[1]);
        release(b);
        return ok;
    }
    wn = conv(level, b, 1, NULL);
    if (need) *need = wn;
    if (!buf || cb < wn) { release(b); SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    conv(level, b, 1, buf);
    release(b);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

static BOOL traced(const char *what, DWORD a, DWORD b, DWORD c, BOOL r)
{
    DWORD le = GetLastError();
    kex_trace(what, a, b, c, ((DWORD)(r != 0) << 16) | (le & 0xFFFF));
    SetLastError(le);
    return r;
}

BOOL KEXAPI kex_GetPrinterW(HANDLE h, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need)
{
    return traced("spool GetPrinterW handle/level/cb/ok+err", (DWORD)h, level, cb, get_printer_w(h, level, buf, cb, need));
}

BOOL KEXAPI kex_GetPrinterDriverW(HANDLE h, LPWSTR env, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need)
{
    typedef BOOL (WINAPI *T)(HANDLE, LPSTR, DWORD, LPBYTE, DWORD, LPDWORD);
    T f = (T)(void *)kex_sysproc("WINSPOOL.DRV", "GetPrinterDriverA");
    char e[64]; BYTE *b = NULL; DWORD n = 0, room = 0; BOOL ok = FALSE; int t;
    if (need) *need = 0;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!level || level > 3) { SetLastError(ERROR_INVALID_LEVEL); return traced("spool GetPrinterDriverW", (DWORD)h, level, cb, FALSE); }
    if (env && !lstrcmpiW(env, L"Windows NT x86")) env = NULL;         /* "this Windows" for an XP program */
    for (t = 0; t < 4; t++) {
        SPOOL(ok, f(h, w2a(env && *env ? env : NULL, e, sizeof e), level, b, room, &n), !ok);
        if ((ok && b) || GetLastError() != ERROR_INSUFFICIENT_BUFFER || !n) break;
        release(b);
        if (!(b = alloc(room = n))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (!ok || !b) { release(b); return traced("spool GetPrinterDriverW", (DWORD)h, level, cb, FALSE); }
    return traced("spool GetPrinterDriverW", (DWORD)h, level, cb, deliver(&l_driver[level], b, 1, buf, cb, need, NULL));
}

/* Strings are converted; every other type passes. Windows 98's W stub returns 0 (success) and touches nothing. */
DWORD KEXAPI kex_GetPrinterDataW(HANDLE h, LPWSTR name, LPDWORD type, LPBYTE buf, DWORD cb, LPDWORD need)
{
    typedef DWORD (WINAPI *T)(HANDLE, LPSTR, LPDWORD, LPBYTE, DWORD, LPDWORD);
    T f = (T)(void *)kex_sysproc("WINSPOOL.DRV", "GetPrinterDataA");
    char nm[MAX_PATH]; DWORD ty = 0, n = 0, r; BYTE *b;
    if (need) *need = 0;
    if (h == SERVER_HANDLE) return ERROR_INVALID_PARAMETER;             /* no server data on 98 */
    if (!f) return ERROR_CALL_NOT_IMPLEMENTED;
    if (!name) return ERROR_INVALID_PARAMETER;
    if (!(b = alloc(4096))) return ERROR_NOT_ENOUGH_MEMORY;
    SPOOL(r, f(h, w2a(name, nm, sizeof nm), &ty, b, 4096, &n), (r == ERROR_INVALID_PARAMETER && (SetLastError(r), TRUE)));
    if (r == ERROR_MORE_DATA && n > 4096) {
        DWORD cap = n;
        release(b);
        if (!(b = alloc(cap))) return ERROR_NOT_ENOUGH_MEMORY;
        r = f(h, nm, &ty, b, cap, &n);
    }
    kex_trace(nm, r, ty, n, cb);
    if (r == ERROR_SUCCESS) {
        BOOL s = ty == REG_SZ || ty == REG_EXPAND_SZ || ty == REG_MULTI_SZ;
        DWORD wn = s ? (n ? 2 * (DWORD)MultiByteToWideChar(CP_ACP, 0, (LPCSTR)b, n, NULL, 0) : 0) : n;
        if (type) *type = ty;
        if (need) *need = wn;
        if (wn && (!buf || cb < wn)) r = ERROR_MORE_DATA;
        else if (s && wn) MultiByteToWideChar(CP_ACP, 0, (LPCSTR)b, n, (LPWSTR)buf, wn / 2);
        else if (wn) memcpy(buf, b, wn);
    }
    release(b);
    return r;
}

/* Windows 2000's keys: 98 has the one the plain call uses, "PrinterDriverData". */
DWORD KEXAPI kex_GetPrinterDataExW(HANDLE h, LPCWSTR key, LPCWSTR name, LPDWORD type, LPBYTE buf, DWORD cb, LPDWORD need)
{
    if (need) *need = 0;
    if (!key || !name) return ERROR_INVALID_PARAMETER;
    if (lstrcmpiW(key, L"PrinterDriverData")) return ERROR_FILE_NOT_FOUND;
    return kex_GetPrinterDataW(h, (LPWSTR)name, type, buf, cb, need);
}

BOOL KEXAPI kex_EnumJobsW(HANDLE h, DWORD first, DWORD count, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    typedef BOOL (WINAPI *T)(HANDLE, DWORD, DWORD, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    T f = (T)(void *)kex_sysproc("WINSPOOL.DRV", "EnumJobsA");
    BYTE *b = NULL; DWORD n = 0, room = 0, k = 0; BOOL ok = FALSE; int t;
    if (need) *need = 0;
    if (ret) *ret = 0;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!level || level > 2) { SetLastError(ERROR_INVALID_LEVEL); return FALSE; }
    for (t = 0; t < 4; t++) {                                           /* jobs may be added between the calls */
        SPOOL(ok, f(h, first, count, level, b, room, &n, &k), !ok);
        if (ok || GetLastError() != ERROR_INSUFFICIENT_BUFFER || !n) break;
        release(b);
        if (!(b = alloc(room = n))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (!ok) { release(b); return traced("spool EnumJobsW", (DWORD)h, level, cb, FALSE); }
    return traced("spool EnumJobsW", (DWORD)h, level, k, deliver(&l_job[level], b, b ? k : 0, buf, cb, need, ret));
}

BOOL KEXAPI kex_GetJobW(HANDLE h, DWORD job, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need)
{
    typedef BOOL (WINAPI *T)(HANDLE, DWORD, DWORD, LPBYTE, DWORD, LPDWORD);
    T f = (T)(void *)kex_sysproc("WINSPOOL.DRV", "GetJobA");
    BYTE *b = NULL; DWORD n = 0, room = 0; BOOL ok = FALSE; int t;
    if (need) *need = 0;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!level || level > 2) { SetLastError(ERROR_INVALID_LEVEL); return FALSE; }
    for (t = 0; t < 4; t++) {
        SPOOL(ok, f(h, job, level, b, room, &n), !ok);
        if ((ok && b) || GetLastError() != ERROR_INSUFFICIENT_BUFFER || !n) break;
        release(b);
        if (!(b = alloc(room = n))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (!ok || !b) { release(b); return traced("spool GetJobW", (DWORD)h, job, level, FALSE); }
    return traced("spool GetJobW", (DWORD)h, job, level, deliver(&l_job[level], b, 1, buf, cb, need, NULL));
}

BOOL KEXAPI kex_EnumPortsW(LPWSTR server, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    typedef BOOL (WINAPI *T)(LPSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    T f = (T)(void *)kex_sysproc("WINSPOOL.DRV", "EnumPortsA");
    char s[MAX_PATH]; BYTE *b = NULL; DWORD n = 0, room = 0, k = 0; BOOL ok = FALSE; int t;
    if (need) *need = 0;
    if (ret) *ret = 0;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!level || level > 2) { SetLastError(ERROR_INVALID_LEVEL); return FALSE; }
    for (t = 0; t < 4; t++) {
        SPOOL(ok, f(w2a(server && *server ? server : NULL, s, sizeof s), level, b, room, &n, &k), !ok);
        if (ok || GetLastError() != ERROR_INSUFFICIENT_BUFFER || !n) break;
        release(b);
        if (!(b = alloc(room = n))) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    }
    if (!ok) { release(b); return FALSE; }
    return deliver(&l_port[level], b, b ? k : 0, buf, cb, need, ret);
}

/* EnumPrintersA level 5; FALSE = the spooler did not answer. *b (release it) is NULL when there are no printers. */
static BOOL list5(DWORD flags, BYTE **b, DWORD *k)
{
    T_EPA f = (T_EPA)(void *)kex_sysproc("WINSPOOL.DRV", "EnumPrintersA"); DWORD n = 0, room = 0; BOOL ok; int t;
    *b = NULL; *k = 0;
    if (!f) return FALSE;
    for (t = 0; t < 4; t++) {
        SPOOL(ok, f(flags, NULL, 5, *b, room, &n, k), !ok);
        if (ok) { if (!*b) *k = 0; return TRUE; }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || !n) break;
        release(*b);
        if (!(*b = alloc(room = n))) break;
    }
    release(*b);
    *b = NULL; *k = 0;
    return FALSE;
}

/* The default printer: Windows 98 keeps it in WIN.INI ("device=name,driver,port") and marks it in EnumPrinters. */
static BOOL default_printer(char *out, int cap)
{
    BYTE *b; DWORD k; int i;
    out[0] = 0;
    {
        if (list5(PRINTER_ENUM_DEFAULT, &b, &k) && k && *(LPSTR *)b) lstrcpynA(out, *(LPSTR *)b, cap);
        release(b);
    }
    if (!out[0] && GetProfileStringA("windows", "device", "", out, cap))
        for (i = 0; out[i]; i++) if (out[i] == ',') out[i] = 0;
    return out[0] != 0;
}

static BOOL get_default(void *buf, LPDWORD cch, BOOL wide)
{
    char nm[MAX_PATH]; DWORD l;
    if (!cch) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!default_printer(nm, sizeof nm)) { SetLastError(ERROR_FILE_NOT_FOUND); return FALSE; }   /* as on NT without a printer */
    l = wide ? a_wlen(nm) : (DWORD)lstrlenA(nm) + 1;
    if (!buf || *cch < l) { *cch = l; SetLastError(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (wide) MultiByteToWideChar(CP_ACP, 0, nm, -1, (LPWSTR)buf, l); else lstrcpyA((LPSTR)buf, nm);
    *cch = l;
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

BOOL KEXAPI kex_GetDefaultPrinterW(LPWSTR buf, LPDWORD cch)
{ DWORD c = cch ? *cch : 0; BOOL r = get_default(buf, cch, TRUE); return traced("spool GetDefaultPrinterW buffer/room/caller/ok+err", (DWORD)buf, c, (DWORD)(ULONG_PTR)__builtin_return_address(0), r); }
BOOL KEXAPI kex_GetDefaultPrinterA(LPSTR buf, LPDWORD cch)
{ DWORD c = cch ? *cch : 0; BOOL r = get_default(buf, cch, FALSE); return traced("spool GetDefaultPrinterA buffer/room/caller/ok+err", (DWORD)buf, c, (DWORD)(ULONG_PTR)__builtin_return_address(0), r); }

/* Windows 2000's check of a DEVMODE's sizes against its buffer (Office 2010 looks these up; Windows 98 has neither). */
static BOOL valid_dm(const BYTE *dm, SIZE_T cb, DWORD off_size, DWORD min)
{
    WORD size, extra;
    if (dm && cb >= min && !IsBadReadPtr(dm, cb)) {
        size = *(const WORD *)(dm + off_size); extra = *(const WORD *)(dm + off_size + 2);
        if (size >= min && (SIZE_T)size + extra <= cb) return TRUE;
    }
    SetLastError(ERROR_INVALID_DATA);
    return FALSE;
}
BOOL KEXAPI kex_IsValidDevmodeW(PDEVMODEW dm, SIZE_T cb)
{ return valid_dm((const BYTE *)dm, cb, FIELD_OFFSET(DEVMODEW, dmSize), FIELD_OFFSET(DEVMODEW, dmFields) + 4); }
BOOL KEXAPI kex_IsValidDevmodeA(PDEVMODEA dm, SIZE_T cb)
{ return valid_dm((const BYTE *)dm, cb, FIELD_OFFSET(DEVMODEA, dmSize), FIELD_OFFSET(DEVMODEA, dmFields) + 4); }

static BOOL set_default(LPCSTR name)
{
    T_OPA op = (T_OPA)(void *)kex_sysproc("WINSPOOL.DRV", "OpenPrinterA");
    T_CP cp = (T_CP)(void *)kex_sysproc("WINSPOOL.DRV", "ClosePrinter");
    T_SPA sp = (T_SPA)(void *)kex_sysproc("WINSPOOL.DRV", "SetPrinterA");
    char first[MAX_PATH], now[MAX_PATH]; HANDLE h = NULL; BYTE *b; BOOL ok; DWORD le;
    BOOL have = default_printer(now, sizeof now);
    if (!op || !cp || !sp) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    if (!name || !*name) {                                              /* NT: choose one if there is no default printer */
        DWORD k;
        if (have) { SetLastError(ERROR_SUCCESS); return TRUE; }
        first[0] = 0;
        if (list5(PRINTER_ENUM_LOCAL, &b, &k) && k) lstrcpynA(first, *(LPSTR *)b, sizeof first);
        release(b);
        if (!first[0]) { SetLastError(ERROR_INVALID_PRINTER_NAME); return FALSE; }
        name = first;
    }
    if (have && !lstrcmpiA(now, name)) { SetLastError(ERROR_SUCCESS); return TRUE; }
    SPOOL(ok, op((LPSTR)name, &h, NULL), !ok);
    if (!ok || !h) { SetLastError(ERROR_INVALID_PRINTER_NAME); return FALSE; }
    if (!(b = get_printer_a(h, 2))) { le = GetLastError(); cp(h); SetLastError(le); return FALSE; }
    ((DWORD *)b)[13] |= 4;                                              /* PRINTER_ATTRIBUTE_DEFAULT (Windows 9x) */
    SPOOL(ok, sp(h, 2, b, 0), !ok);
    le = GetLastError();
    release(b);
    cp(h);
    if (ok) {
        typedef LRESULT (WINAPI *T_SMT)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, PDWORD_PTR);
        T_SMT smt = (T_SMT)(void *)kex_sysproc("USER32.DLL", "SendMessageTimeoutA"); DWORD_PTR res;
        if (smt) smt(HWND_BROADCAST, WM_SETTINGCHANGE, 0, (LPARAM)"windows", SMTO_ABORTIFHUNG, 1000, &res);
    }
    SetLastError(ok ? ERROR_SUCCESS : le);
    return ok;
}

BOOL KEXAPI kex_SetDefaultPrinterA(LPCSTR name) { return traced(name ? name : "spool SetDefaultPrinter(NULL)", 0, 0, 0, set_default(name)); }
BOOL KEXAPI kex_SetDefaultPrinterW(LPCWSTR name)
{
    char a[MAX_PATH];
    return kex_SetDefaultPrinterA(w2a(name, a, sizeof a));
}

/* DC_SIZE is the size of the program's own DEVMODE: W programs were told the A size (148, not 212). */
DWORD KEXAPI kex_DeviceCapabilitiesW(LPCWSTR dev, LPCWSTR port, WORD cap, LPWSTR out, const DEVMODEW *dm)
{
    typedef int (WINAPI *T)(LPCWSTR, LPCWSTR, WORD, LPWSTR, const DEVMODEW *);
    T f = (T)(void *)prev("DeviceCapabilitiesW"); int r; DWORD le;
    if (!f || (void *)f == (void *)kex_DeviceCapabilitiesW) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return (DWORD)-1; }
    SPOOL(r, f(dev, port, cap, out, dm), r == -1);
    le = GetLastError();
    if (cap == DC_SIZE && r > 0 && r <= (int)sizeof(DEVMODEA)) r += CCHDEVICENAME + (r > (int)DM_FORM_A ? CCHFORMNAME : 0);
    kex_trace("spool DeviceCapabilitiesW cap/out/result/err", cap, (DWORD)out, (DWORD)r, le);
    SetLastError(le);
    return (DWORD)r;
}
LONG KEXAPI kex_DocumentPropertiesW(HWND wnd, HANDLE h, LPWSTR name, PDEVMODEW out, PDEVMODEW in, DWORD mode)
{
    typedef LONG (WINAPI *T)(HWND, HANDLE, LPWSTR, PDEVMODEW, PDEVMODEW, DWORD);
    T f = (T)(void *)prev("DocumentPropertiesW"); LONG r; DWORD le;
    if (!f || (void *)f == (void *)kex_DocumentPropertiesW) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return -1; }
    SPOOL(r, f(wnd, h, name, out, in, mode), r < 0);
    le = GetLastError();
    if (r > 0 && out && (mode & DM_OUT_BUFFER)) { BYTE *b = get_printer_a(h, 5); if (b) dm_name_w(out, *(LPCSTR *)b); else if (name) kex_dm_name(out, name, TRUE); release(b); }
    kex_trace("spool DocumentPropertiesW out/in/mode/result", (DWORD)out, (DWORD)in, mode, (DWORD)r);
    SetLastError(le);
    return r;
}

/* The ANSI forms for modern programs: Windows 98's own, with the printer's name in the DEVMODE as above. */
LONG KEXAPI kex_DocumentPropertiesA(HWND wnd, HANDLE h, LPSTR name, PDEVMODEA out, PDEVMODEA in, DWORD mode)
{
    typedef LONG (WINAPI *T)(HWND, HANDLE, LPSTR, PDEVMODEA, PDEVMODEA, DWORD);
    T f = (T)(void *)kex_sysproc("WINSPOOL.DRV", "DocumentPropertiesA"); LONG r; DWORD le;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return -1; }
    SPOOL(r, f(wnd, h, name, out, in, mode), r < 0);
    le = GetLastError();
    if (r > 0 && out && (mode & DM_OUT_BUFFER)) { BYTE *b = get_printer_a(h, 5); kex_dm_name(out, b ? *(LPCSTR *)b : name, FALSE); release(b); }
    SetLastError(le);
    return r;
}
static void info2a_names(LPBYTE buf, DWORD n)
{
    DWORD i;
    for (i = 0; i < n; i++) kex_dm_name(((void **)(buf + i * 84))[7], ((LPCSTR *)(buf + i * 84))[1], FALSE);
}
BOOL KEXAPI kex_GetPrinterA(HANDLE h, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need)
{
    T_GPA f = (T_GPA)(void *)kex_sysproc("WINSPOOL.DRV", "GetPrinterA"); BOOL r;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    SPOOL(r, f(h, level, buf, cb, need), !r);
    if (r && buf && level == 2) info2a_names(buf, 1);
    return r;
}
BOOL KEXAPI kex_EnumPrintersA(DWORD flags, LPSTR name, DWORD level, LPBYTE buf, DWORD cb, LPDWORD need, LPDWORD ret)
{
    T_EPA f = (T_EPA)(void *)kex_sysproc("WINSPOOL.DRV", "EnumPrintersA"); BOOL r;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    SPOOL(r, f(flags, name, level, buf, cb, need, ret), !r);
    if (r && buf && cb && ret && level == 2) info2a_names(buf, *ret);
    return r;
}

/* build NEXT: Windows NT keeps the printers of a user in the registry, HKCU\Software\Microsoft\Windows NT\CurrentVersion:
 * Devices ("name" = "winspool,port"), PrinterPorts ("winspool,port,15,45") and Windows\Device ("name,winspool,port").
 * Windows 98 has the same three only in WIN.INI ([Devices], [PrinterPorts], [windows] device). Excel 2010 takes a printer's
 * port from Devices: without it Application.ActivePrinter was "unknown printer (check your Control Panel)" (measured: with
 * the value written by hand it is "name on FILE:"). When a modern program opens one of the three keys, it is brought up to
 * date from the installed printers first. Windows 98's own programs do not use these keys. */
static BOOL tail_is(LPCWSTR s, int a, LPCWSTR t)
{
    int b = lstrlenW(t);
    if (a < b || (a > b && s[a - b - 1] != L'\\')) return FALSE;
    for (s += a - b; *t; s++, t++) {
        WCHAR x = *s, y = *t;
        if (x >= 'A' && x <= 'Z') x += 32;
        if (y >= 'A' && y <= 'Z') y += 32;
        if (x != y) return FALSE;
    }
    return TRUE;
}

static void set_if_other(HKEY k, LPCSTR name, LPCSTR val)
{
    char old[MAX_PATH + 40]; DWORD t = 0, n = sizeof old;
    if (RegQueryValueExA(k, name, NULL, &t, (BYTE *)old, &n) == ERROR_SUCCESS && t == REG_SZ && !lstrcmpA(old, val)) return;
    RegSetValueExA(k, name, 0, REG_SZ, (const BYTE *)val, lstrlenA(val) + 1);
}

static void regkey(DWORD which, BYTE *b, DWORD k);
/* Called before any of RegOpenKey(Ex)A/W and RegCreateKey(Ex)A/W: one of the three keys by its path below any key that is not
 * HKEY_LOCAL_MACHINE itself, or, from HKEY_CURRENT_USER / HKEY_USERS, a parent through which a program may go on to them. */
void kex_prn_regkeys(HKEY root, LPCWSTR sub)
{
    BYTE *b; DWORD k, le, which; BOOL user = root == HKEY_CURRENT_USER || root == HKEY_USERS; int n;
    if (!sub || !root || root == HKEY_LOCAL_MACHINE || root == HKEY_CLASSES_ROOT || (!user && (LONG)(LONG_PTR)root < 0 && (DWORD)(ULONG_PTR)root < 0x80000010UL)) return;
    n = lstrlenW(sub);
    while (n && sub[n - 1] == L'\\') n--;
    if (n < 20 || (sub[n - 8] != L'\\' && sub[n - 11] != L'\\' && sub[n - 13] != L'\\' && sub[n - 15] != L'\\')) return;   /* most calls end here */
    if (tail_is(sub, n, L"Windows NT\\CurrentVersion\\Devices")) which = 1;
    else if (tail_is(sub, n, L"Windows NT\\CurrentVersion\\PrinterPorts")) which = 2;
    else if (tail_is(sub, n, L"Windows NT\\CurrentVersion\\Windows")) which = 4;
    else if (user && (tail_is(sub, n, L"Windows NT\\CurrentVersion") || tail_is(sub, n, L"Microsoft\\Windows NT"))) which = 7;
    else return;
    le = GetLastError();
    if (list5(PRINTER_ENUM_LOCAL, &b, &k)) {                            /* 98: network printers too */
        for (n = 0; n < 3; n++) if (which & (1u << n)) regkey((DWORD)n, b, k);
        release(b);
    }
    SetLastError(le);
}
static void regkey(DWORD which, BYTE *b, DWORD k)
{
    static const char base[] = "Software\\Microsoft\\Windows NT\\CurrentVersion\\";
    static const char *const key[] = { "Devices", "PrinterPorts", "Windows" };
    DWORD i; char path[96], val[2 * MAX_PATH], nm[MAX_PATH]; HKEY hk;
    lstrcpyA(path, base); lstrcatA(path, key[which]);
    if (!k && RegOpenKeyExA(HKEY_CURRENT_USER, path, 0, KEY_READ | KEY_WRITE, &hk) != ERROR_SUCCESS) return;
    if (k && RegCreateKeyExA(HKEY_CURRENT_USER, path, 0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk, &i) != ERROR_SUCCESS) return;
    if (which == 2) {
        char *port = NULL;
        if (default_printer(nm, sizeof nm)) {
            for (i = 0; i < k; i++) if (!lstrcmpiA(((LPSTR *)(b + i * 20))[0], nm)) port = ((LPSTR *)(b + i * 20))[1];
            if (port && lstrlenA(port) < MAX_PATH - 20) { lstrcpyA(val, nm); lstrcatA(val, ",winspool,"); lstrcatA(val, port); set_if_other(hk, "Device", val); }
        } else RegDeleteValueA(hk, "Device");
    } else {
        for (i = 0; ; ) {                                               /* printers that are gone */
            DWORD l = sizeof nm, l2 = sizeof val - 1, j; LONG e = RegEnumValueA(hk, i, nm, &l, NULL, NULL, (BYTE *)val, &l2);
            if (e == ERROR_MORE_DATA) { i++; continue; }
            if (e != ERROR_SUCCESS) break;
            val[l2] = 0; val[9] = 0;
            if (lstrcmpA(val, "winspool,")) { i++; continue; }          /* not ours */
            for (j = 0; j < k; j++) if (!lstrcmpiA(((LPSTR *)(b + j * 20))[0], nm)) break;
            if (j < k || RegDeleteValueA(hk, nm) != ERROR_SUCCESS) i++;
        }
        for (i = 0; i < k; i++) {
            LPSTR name = ((LPSTR *)(b + i * 20))[0], port = ((LPSTR *)(b + i * 20))[1];
            if (!name || !port || lstrlenA(port) >= MAX_PATH) continue;
            lstrcpyA(val, "winspool,"); lstrcatA(val, port);
            if (which == 1) lstrcatA(val, ",15,45");
            set_if_other(hk, name, val);
        }
    }
    RegCloseKey(hk);
}
