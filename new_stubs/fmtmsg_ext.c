/* fmtmsg_ext.c - FormatMessageW with NT's insert formatting (build 125).
 *
 * Measured in the test VM (FMSG.EXE, an NT program through KernelEx/kexnt on Windows 98):
 *   "n=%1!u!"           -> "n=42"      but GetLastError 87 after a SUCCESSFUL call
 *   "n=%1!I64u! KB"     -> "n=I64u KB" (64-bit printf specifier not understood) and error 87
 * Visual Studio 2010's SetupUi.dll formats sizes with "%1!I64u!" through FormatMessageW(FROM_STRING |
 * ALLOCATE_BUFFER), calls SetLastError(0) first and treats any last error afterwards as E_OUTOFMEMORY -> the
 * Visual C++ 2010 setup ended silently when Install was pressed (DBG.EXE: CAtlException 8007000E, format "I64u").
 * Here FormatMessageW formats the inserts itself, as NT does: %1..%99 with optional !printf-spec! (s S c C d i u
 * x X o p with flags, width, precision, '*', h l ll I64 I32 sizes; default !s!), %0 %% %n %r %t %b %. %! %space,
 * arguments from a va_list or FORMAT_MESSAGE_ARGUMENT_ARRAY (4-byte slots, a 64-bit value takes two), and
 * FORMAT_MESSAGE_MAX_WIDTH_MASK (line breaks of the text become spaces). Messages from a module or the system
 * are fetched with IGNORE_INSERTS from the previous implementation and formatted here. The last error is left
 * alone on success. IGNORE_INSERTS calls go to the previous implementation unchanged. */
#include "kexnt_common.h"

FARPROC kex_prev_impl(const char *dll, const char *name);
typedef DWORD (WINAPI *T_FMW)(DWORD, LPCVOID, DWORD, DWORD, LPWSTR, DWORD, va_list *);

typedef struct { WCHAR *p; DWORD n, cap; int oom; } FBUF;
static void put(FBUF *o, WCHAR c)
{
    if (o->n + 2 > o->cap) {
        DWORD nc = o->cap ? o->cap * 2 : 256; WCHAR *np = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, nc * sizeof(WCHAR));
        if (!np) { o->oom = 1; return; }
        if (o->p) { CopyMemory(np, o->p, o->n * sizeof(WCHAR)); HeapFree(GetProcessHeap(), 0, o->p); }
        o->p = np; o->cap = nc;
    }
    o->p[o->n++] = c;
}

/* one printf conversion of a 64-bit value / string into o */
static void conv(FBUF *o, const WCHAR *spec, int slen, const DWORD *args, int nargs, int *ix)
{
    int left = 0, plus = 0, space = 0, alt = 0, zero = 0, width = -1, prec = -1, size = 0, i = 0; WCHAR t;
    WCHAR tmp[80]; int tn = 0; ULONGLONG v = 0; int neg = 0;
    #define ARG() (*ix < nargs ? args[(*ix)++] : 0)
    for (; i < slen; i++) {
        if (spec[i] == '-') left = 1; else if (spec[i] == '+') plus = 1; else if (spec[i] == ' ') space = 1;
        else if (spec[i] == '#') alt = 1; else if (spec[i] == '0') zero = 1; else break;
    }
    if (i < slen && spec[i] == '*') { width = (int)ARG(); i++; } else { while (i < slen && spec[i] >= '0' && spec[i] <= '9') width = (width < 0 ? 0 : width * 10) + (spec[i++] - '0'); }
    if (i < slen && spec[i] == '.') { i++; prec = 0; if (i < slen && spec[i] == '*') { prec = (int)ARG(); i++; } else while (i < slen && spec[i] >= '0' && spec[i] <= '9') prec = prec * 10 + (spec[i++] - '0'); }
    for (;;) {
        if (i + 2 < slen && spec[i] == 'I' && spec[i + 1] == '6' && spec[i + 2] == '4') { size = 64; i += 3; }
        else if (i + 2 < slen && spec[i] == 'I' && spec[i + 1] == '3' && spec[i + 2] == '2') { i += 3; }
        else if (i < slen && spec[i] == 'I') { i++; }
        else if (i + 1 < slen && spec[i] == 'l' && spec[i + 1] == 'l') { size = 64; i += 2; }
        else if (i < slen && (spec[i] == 'l' || spec[i] == 'h' || spec[i] == 'w')) { if (spec[i] == 'h') size = 16; i++; }
        else break;
    }
    t = i < slen ? spec[i] : 's';
    if (t == 's' || t == 'S') {
        const void *s = (const void *)(ULONG_PTR)ARG(); int wide = (t == 's') ^ (size == 16), len = 0, k;
        WCHAR *ws = NULL; char *as = NULL;
        if (!s) { s = L"(null)"; wide = 1; }
        if (wide) { ws = (WCHAR *)s; if (IsBadStringPtrW(ws, 0x7FFF)) ws = L"(bad)"; while (ws[len] && (prec < 0 || len < prec)) len++; }
        else { as = (char *)s; if (IsBadStringPtrA(as, 0x7FFF)) as = "(bad)"; while (as[len] && (prec < 0 || len < prec)) len++; }
        if (!left) for (k = len; k < width; k++) put(o, ' ');
        if (wide) for (k = 0; k < len; k++) put(o, ws[k]);
        else { WCHAR c; for (k = 0; k < len; k++) { MultiByteToWideChar(CP_ACP, 0, as + k, IsDBCSLeadByte((BYTE)as[k]) && as[k + 1] ? 2 : 1, &c, 1);
                                                   if (IsDBCSLeadByte((BYTE)as[k]) && as[k + 1]) k++; put(o, c); } }
        if (left) for (k = len; k < width; k++) put(o, ' ');
        return;
    }
    if (t == 'c' || t == 'C') {
        DWORD c = ARG(); WCHAR w = (WCHAR)c; int k;
        if ((t == 'c') ^ (size == 16)) w = (WCHAR)c; else { char a = (char)c; MultiByteToWideChar(CP_ACP, 0, &a, 1, &w, 1); }
        if (!left) for (k = 1; k < width; k++) put(o, ' ');
        put(o, w);
        if (left) for (k = 1; k < width; k++) put(o, ' ');
        return;
    }
    if (size == 64) { DWORD lo = ARG(), hi = ARG(); v = ((ULONGLONG)hi << 32) | lo; }
    else { DWORD d = ARG(); if (size == 16) d &= 0xFFFF; v = d;
           if ((t == 'd' || t == 'i') && (size == 16 ? (d & 0x8000) != 0 : (LONG)d < 0)) v = (ULONGLONG)(LONGLONG)(size == 16 ? (LONG)(SHORT)d : (LONG)d); }
    if (t == 'd' || t == 'i') { if ((LONGLONG)v < 0) { neg = 1; v = (ULONGLONG)(-(LONGLONG)v); } }
    {   int base = (t == 'x' || t == 'X' || t == 'p') ? 16 : t == 'o' ? 8 : 10, k, digits; const char *dg = t == 'X' ? "0123456789ABCDEF" : "0123456789abcdef";
        WCHAR pre[4]; int pn = 0;
        if (t == 'p') { prec = size == 64 ? 16 : 8; }
        if (!v && prec == 0) tn = 0; else do { tmp[tn++] = (WCHAR)dg[v % base]; v /= base; } while (v && tn < 70);
        digits = tn;
        if (neg) pre[pn++] = '-'; else if (plus && (t == 'd' || t == 'i')) pre[pn++] = '+'; else if (space && (t == 'd' || t == 'i')) pre[pn++] = ' ';
        if (alt && base == 16 && digits) { pre[pn++] = '0'; pre[pn++] = (WCHAR)(t == 'X' ? 'X' : 'x'); }
        if (alt && base == 8) { pre[pn++] = '0'; }
        {   int zeros = prec > digits ? prec - digits : 0, total = pn + zeros + digits;
            if (zero && !left && prec < 0 && width > total) { zeros += width - total; total = width; }
            if (!left) for (k = total; k < width; k++) put(o, ' ');
            for (k = 0; k < pn; k++) put(o, pre[k]);
            for (k = 0; k < zeros; k++) put(o, '0');
            while (tn) put(o, tmp[--tn]);
            if (left) for (k = total; k < width; k++) put(o, ' ');
        }
    }
    #undef ARG
}

static BOOL format(const WCHAR *tmpl, DWORD flags, const DWORD *args, FBUF *o)
{
    const WCHAR *p = tmpl; int maxw = (flags & 0xFF) == 0xFF;
    while (*p && !o->oom) {
        if (*p == '%') {
            p++;
            if (*p >= '1' && *p <= '9') {
                int n = *p++ - '0', ix; const WCHAR *spec = L"s"; int slen = 1;
                if (*p >= '0' && *p <= '9') n = n * 10 + (*p++ - '0');
                if (*p == '!') { const WCHAR *e = p + 1; while (*e && *e != '!') e++; if (*e) { spec = p + 1; slen = (int)(e - p - 1); p = e + 1; } }
                if (!args) { SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }
                ix = n - 1;
                conv(o, spec, slen, args, 99 + 2, &ix);
            } else if (*p == '0') break;
            else if (*p == 'n') { put(o, '\r'); put(o, '\n'); p++; }
            else if (*p == 'r') { put(o, '\r'); p++; }
            else if (*p == 't') { put(o, '\t'); p++; }
            else if (*p == 'b') { put(o, ' '); p++; }
            else if (*p) put(o, *p++);           /* %% %. %! %space and anything else: the character itself */
        } else if (maxw && (*p == '\r' || *p == '\n')) {
            if (*p == '\r' && p[1] == '\n') p++;
            put(o, ' '); p++;
        } else put(o, *p++);
    }
    return !o->oom;
}

/* build 176: Windows 98's system message table has no text for Winsock errors (10004-11999): FormatMessage(FROM_SYSTEM)
 * fails with 317 (probes/fmwsa.c). NT has text for all of them, and Chromium's network service formats a failed host
 * lookup with FormatMessageW(ALLOCATE_BUFFER | FROM_SYSTEM) and builds a string_view from the buffer without a NULL
 * check (net/dns/host_resolver_system_task.cc): a NULL buffer is a libc++ hardening assertion -> abort() -> the network
 * service dies, every request in flight fails (YouTube playback error after ~30 s, NetLog cut off). kexnt supplies its
 * own short text (description and symbolic name). KexNG\\WsaMessages=0 = old behaviour. */
static const struct { DWORD code; const WCHAR *text; } g_wsa[] = {
    { 10004, L"A blocking call was interrupted (WSAEINTR)." },
    { 10009, L"Bad socket handle (WSAEBADF)." },
    { 10013, L"Access to the socket was refused (WSAEACCES)." },
    { 10014, L"Bad address in an argument (WSAEFAULT)." },
    { 10022, L"Invalid argument (WSAEINVAL)." },
    { 10024, L"Too many open sockets (WSAEMFILE)." },
    { 10035, L"The operation would block (WSAEWOULDBLOCK)." },
    { 10036, L"A blocking operation is in progress (WSAEINPROGRESS)." },
    { 10037, L"An operation is already in progress (WSAEALREADY)." },
    { 10038, L"Not a socket (WSAENOTSOCK)." },
    { 10039, L"Destination address required (WSAEDESTADDRREQ)." },
    { 10040, L"Message too long (WSAEMSGSIZE)." },
    { 10041, L"Wrong protocol type for the socket (WSAEPROTOTYPE)." },
    { 10042, L"Unknown protocol option (WSAENOPROTOOPT)." },
    { 10043, L"Protocol not supported (WSAEPROTONOSUPPORT)." },
    { 10044, L"Socket type not supported (WSAESOCKTNOSUPPORT)." },
    { 10045, L"Operation not supported (WSAEOPNOTSUPP)." },
    { 10046, L"Protocol family not supported (WSAEPFNOSUPPORT)." },
    { 10047, L"Address family not supported (WSAEAFNOSUPPORT)." },
    { 10048, L"Address already in use (WSAEADDRINUSE)." },
    { 10049, L"Address not available (WSAEADDRNOTAVAIL)." },
    { 10050, L"Network is down (WSAENETDOWN)." },
    { 10051, L"Network unreachable (WSAENETUNREACH)." },
    { 10052, L"Connection reset by the network (WSAENETRESET)." },
    { 10053, L"Connection aborted (WSAECONNABORTED)." },
    { 10054, L"Connection reset by the remote host (WSAECONNRESET)." },
    { 10055, L"No buffer space (WSAENOBUFS)." },
    { 10056, L"Socket already connected (WSAEISCONN)." },
    { 10057, L"Socket not connected (WSAENOTCONN)." },
    { 10058, L"Socket already shut down (WSAESHUTDOWN)." },
    { 10059, L"Too many references (WSAETOOMANYREFS)." },
    { 10060, L"Connection timed out (WSAETIMEDOUT)." },
    { 10061, L"Connection refused (WSAECONNREFUSED)." },
    { 10062, L"Name loop (WSAELOOP)." },
    { 10063, L"Name too long (WSAENAMETOOLONG)." },
    { 10064, L"Host is down (WSAEHOSTDOWN)." },
    { 10065, L"Host unreachable (WSAEHOSTUNREACH)." },
    { 10066, L"Directory not empty (WSAENOTEMPTY)." },
    { 10067, L"Too many processes (WSAEPROCLIM)." },
    { 10068, L"User quota exceeded (WSAEUSERS)." },
    { 10069, L"Disk quota exceeded (WSAEDQUOT)." },
    { 10070, L"Stale handle (WSAESTALE)." },
    { 10071, L"Item is remote (WSAEREMOTE)." },
    { 10091, L"Network subsystem not ready (WSASYSNOTREADY)." },
    { 10092, L"Winsock version not supported (WSAVERNOTSUPPORTED)." },
    { 10093, L"WSAStartup not called (WSANOTINITIALISED)." },
    { 10101, L"Graceful shutdown in progress (WSAEDISCON)." },
    { 10102, L"No more results (WSAENOMORE)." },
    { 10103, L"Call cancelled (WSAECANCELLED)." },
    { 10104, L"Invalid procedure table (WSAEINVALIDPROCTABLE)." },
    { 10105, L"Invalid service provider (WSAEINVALIDPROVIDER)." },
    { 10106, L"Service provider failed to start (WSAEPROVIDERFAILEDINIT)." },
    { 10107, L"System call failed (WSASYSCALLFAILURE)." },
    { 10108, L"Service not found (WSASERVICE_NOT_FOUND)." },
    { 10109, L"Class type not found (WSATYPE_NOT_FOUND)." },
    { 10110, L"No more results (WSA_E_NO_MORE)." },
    { 10111, L"Call cancelled (WSA_E_CANCELLED)." },
    { 10112, L"Query refused (WSAEREFUSED)." },
    { 11001, L"Host name not found (WSAHOST_NOT_FOUND)." },
    { 11002, L"Temporary name server failure, try again (WSATRY_AGAIN)." },
    { 11003, L"Unrecoverable name server failure (WSANO_RECOVERY)." },
    { 11004, L"No address of the requested type for this name (WSANO_DATA)." }
};
static int wsa_on(void)
{
    static LONG on = -1;
    if (on < 0) {
        HKEY hk; DWORD v = 1, n = sizeof(v);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\KernelEx\\KexNG", 0, KEY_QUERY_VALUE, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "WsaMessages", NULL, NULL, (BYTE *)&v, &n) != ERROR_SUCCESS) v = 1;
            RegCloseKey(hk);
        }
        on = v != 0;
    }
    return (int)on;
}
static const WCHAR *wsa_text(DWORD flags, DWORD msgid)
{
    unsigned i;
    if (!(flags & FORMAT_MESSAGE_FROM_SYSTEM) || (flags & (FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_FROM_STRING))) return NULL;
    if (msgid < 10000 || msgid > 11999 || !wsa_on()) return NULL;
    for (i = 0; i < sizeof(g_wsa) / sizeof(g_wsa[0]); i++) if (g_wsa[i].code == msgid) return g_wsa[i].text;
    return NULL;
}
/* a fetched-like copy (LocalAlloc, CR LF at the end as system messages have) */
static WCHAR *wsa_copy(const WCHAR *t)
{
    DWORD n = lstrlenW(t); WCHAR *r = (WCHAR *)LocalAlloc(LMEM_FIXED, (n + 3) * sizeof(WCHAR));
    if (!r) return NULL;
    CopyMemory(r, t, n * sizeof(WCHAR)); r[n] = '\r'; r[n + 1] = '\n'; r[n + 2] = 0;
    return r;
}

/* build NEXT: the module handle may be kexnt's stand-in for NTDLL (ntfacade_ext.c). Windows does not know it and faults (KERNEL32+e1e1):
 * Chromium's crash handler asks for the text of an NTSTATUS that way. Its messages are those of the real NTDLL. */
HMODULE kex_ntdll_real(HMODULE h);
DWORD KEXAPI kex_FormatMessageA(DWORD flags, LPCVOID src, DWORD msgid, DWORD lang, LPSTR buf, DWORD size, va_list *args)
{
    typedef DWORD (WINAPI *T_FMA)(DWORD, LPCVOID, DWORD, DWORD, LPSTR, DWORD, va_list *); static T_FMA prev;
    if (!prev) prev = (T_FMA)(void *)kex_prev_impl("KERNEL32.DLL", "FormatMessageA");
    if (!prev) prev = (T_FMA)(void *)FormatMessageA;
    if (flags & FORMAT_MESSAGE_FROM_HMODULE) src = kex_ntdll_real((HMODULE)src);
    {   DWORD r; if (flags & FORMAT_MESSAGE_FROM_HMODULE) SetLastError(0);
        r = prev(flags, src, msgid, lang, buf, size, args);
        /* nothing in the module: NT goes on to the system's texts, Windows 98 stops there */
        if (!r && (flags & FORMAT_MESSAGE_FROM_HMODULE) && (flags & FORMAT_MESSAGE_FROM_SYSTEM) && GetLastError() != ERROR_INSUFFICIENT_BUFFER) r = prev(flags & ~FORMAT_MESSAGE_FROM_HMODULE, NULL, msgid, lang, buf, size, args);
        return r; }
}
DWORD KEXAPI kex_FormatMessageW(DWORD flags, LPCVOID src, DWORD msgid, DWORD lang, LPWSTR buf, DWORD size, va_list *args)
{
    static T_FMW prev;
    WCHAR *tmpl = NULL, *fetched = NULL; FBUF o = { 0 }; const DWORD *slots = NULL; DWORD le = GetLastError(), n;
    if (!prev) prev = (T_FMW)(void *)kex_prev_impl("KERNEL32.DLL", "FormatMessageW");
    if (!prev) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
    if (flags & FORMAT_MESSAGE_FROM_HMODULE) src = kex_ntdll_real((HMODULE)src);
    if (flags & FORMAT_MESSAGE_IGNORE_INSERTS) {
        /* build 173: the previous implementation counts the terminating NUL in its result when it allocates the buffer
         * (probe fmsgterm.c: system message 2 -> 45 for 44 characters; with the caller's buffer 44). NT returns the
         * characters without it. Java 8's update scheduler (jusched.exe, flags 1300h) turns every character below 20h
         * among the returned count into a space - that took the NUL too, and the next wcslen read past the heap
         * block: "JUSCHED caused an invalid page fault" at every Windows start. */
        DWORD r; if (flags & FORMAT_MESSAGE_FROM_HMODULE) SetLastError(0);
        r = prev(flags, src, msgid, lang, buf, size, args);
        if (!r && (flags & FORMAT_MESSAGE_FROM_HMODULE) && (flags & FORMAT_MESSAGE_FROM_SYSTEM) && GetLastError() != ERROR_INSUFFICIENT_BUFFER) return kex_FormatMessageW(flags & ~FORMAT_MESSAGE_FROM_HMODULE, NULL, msgid, lang, buf, size, args);
        if (!r && wsa_text(flags, msgid)) {                    /* build 176 */
            WCHAR *t = wsa_copy(wsa_text(flags, msgid)); DWORD n2;
            if (!t) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            n2 = lstrlenW(t);
            if (flags & FORMAT_MESSAGE_ALLOCATE_BUFFER) {
                if (!buf || IsBadWritePtr(buf, sizeof(WCHAR *))) { LocalFree(t); SetLastError(ERROR_INVALID_PARAMETER); return 0; }
                *(WCHAR **)buf = t;
            } else {
                if (!buf || n2 + 1 > size) { LocalFree(t); SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
                CopyMemory(buf, t, (n2 + 1) * sizeof(WCHAR)); LocalFree(t);
            }
            SetLastError(le);
            return n2;
        }
        if (r && buf && (flags & FORMAT_MESSAGE_ALLOCATE_BUFFER)) {
            const WCHAR *t = *(WCHAR **)buf;
            if (t && !IsBadReadPtr(t + r - 1, sizeof(WCHAR)) && t[r - 1] == 0) r--;
        }
        return r;
    }
    if (flags & FORMAT_MESSAGE_FROM_STRING) {
        tmpl = (WCHAR *)src;
        if (!tmpl || IsBadStringPtrW(tmpl, 0x7FFF)) { SetLastError(ERROR_INVALID_PARAMETER); return 0; }
    } else {
        DWORD f2 = (flags & ~(FORMAT_MESSAGE_ARGUMENT_ARRAY | 0xFF)) | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_ALLOCATE_BUFFER;
        DWORD got = prev(f2, src, msgid, lang, (LPWSTR)&fetched, 0, NULL);
        if (!got && (f2 & FORMAT_MESSAGE_FROM_HMODULE) && (f2 & FORMAT_MESSAGE_FROM_SYSTEM)) got = prev(f2 & ~FORMAT_MESSAGE_FROM_HMODULE, NULL, msgid, lang, (LPWSTR)&fetched, 0, NULL);
        if (!got || !fetched) {
            const WCHAR *w = wsa_text(flags, msgid);           /* build 176 */
            if (!w || !(fetched = wsa_copy(w))) return 0;
        }
        tmpl = fetched;
    }
    if (args) slots = (flags & FORMAT_MESSAGE_ARGUMENT_ARRAY) ? (const DWORD *)args : (const DWORD *)*args;
    if (!format(tmpl, flags, slots, &o)) {
        if (fetched) LocalFree(fetched);
        if (o.p) HeapFree(GetProcessHeap(), 0, o.p);
        if (o.oom) SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    if (fetched) LocalFree(fetched);
    n = o.n;
    if (flags & FORMAT_MESSAGE_ALLOCATE_BUFFER) {
        WCHAR *r = (WCHAR *)LocalAlloc(LMEM_FIXED, ((n + 1 > size ? n + 1 : size) ) * sizeof(WCHAR));
        if (!buf || IsBadWritePtr(buf, sizeof(WCHAR *))) { if (r) LocalFree(r); if (o.p) HeapFree(GetProcessHeap(), 0, o.p); SetLastError(ERROR_INVALID_PARAMETER); return 0; }
        if (!r) { if (o.p) HeapFree(GetProcessHeap(), 0, o.p); SetLastError(ERROR_NOT_ENOUGH_MEMORY); return 0; }
        if (n) CopyMemory(r, o.p, n * sizeof(WCHAR));
        r[n] = 0; *(WCHAR **)buf = r;
    } else {
        if (!buf || n + 1 > size) { if (o.p) HeapFree(GetProcessHeap(), 0, o.p); SetLastError(ERROR_INSUFFICIENT_BUFFER); return 0; }
        if (n) CopyMemory(buf, o.p, n * sizeof(WCHAR));
        buf[n] = 0;
    }
    if (o.p) HeapFree(GetProcessHeap(), 0, o.p);
    SetLastError(le);
    return n;
}
