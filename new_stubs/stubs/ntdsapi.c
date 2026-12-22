/* ntdsapi.dll for Windows 98 SE (build NEXT): DsMakeSpn - composes a service principal name from its parts, no directory involved.
 * Written from the public documentation: <service class>/<host>[:<port>][/<service name>]; the host is the instance name, or the
 * service name when no instance name is given; the service name is left out when it equals the host. */
#include <windows.h>
#include <string.h>

DWORD WINAPI DsMakeSpnW(LPCWSTR cls, LPCWSTR service, LPCWSTR instance, USHORT port, LPCWSTR referrer, DWORD *len, LPWSTR out);
DWORD WINAPI DsMakeSpnA(LPCSTR cls, LPCSTR service, LPCSTR instance, USHORT port, LPCSTR referrer, DWORD *len, LPSTR out);

#define MAKE(NAME, CH, PSTR, LEN, CMP)                                                                                     \
DWORD WINAPI NAME(const CH *cls, const CH *service, const CH *instance, USHORT port, const CH *referrer, DWORD *len, PSTR out) \
{                                                                                                                          \
    const CH *host = instance ? instance : service, *tail; CH num[8]; DWORD need, i = 0, k, had; int d = 0; USHORT v = port;  \
    if (!cls || !*cls || !service || !*service || !host || !*host || !len || (*len && !out)) return ERROR_INVALID_PARAMETER;  \
    tail = instance && CMP(instance, service) ? service : NULL;                                                            \
    if (port) { CH t[8]; do { t[d++] = (CH)('0' + v % 10); v = (USHORT)(v / 10); } while (v); for (k = 0; (int)k < d; k++) num[k] = t[d - 1 - (int)k]; } \
    need = (DWORD)LEN(cls) + 1 + (DWORD)LEN(host) + (port ? 1 + (DWORD)d : 0) + (tail ? 1 + (DWORD)LEN(tail) : 0) + 1;      \
    had = *len; *len = need;                                                                                              \
    if (had < need) return ERROR_BUFFER_OVERFLOW;                                                                          \
    for (; *cls; cls++) out[i++] = *cls;                                                                                    \
    out[i++] = '/';                                                                                                        \
    for (; *host; host++) out[i++] = *host;                                                                                 \
    if (port) { out[i++] = ':'; for (k = 0; (int)k < d; k++) out[i++] = num[k]; }                                          \
    if (tail) { out[i++] = '/'; for (; *tail; tail++) out[i++] = *tail; }                                                   \
    out[i] = 0;                                                                                                            \
    return ERROR_SUCCESS;                                                                                                  \
}
static int cmpw(const WCHAR *a, const WCHAR *b)
{
    for (;; a++, b++) { WCHAR x = *a, y = *b; if (x >= 'A' && x <= 'Z') x = (WCHAR)(x + 32); if (y >= 'A' && y <= 'Z') y = (WCHAR)(y + 32);
                        if (x != y) return 1;
                        if (!x) return 0; }
}
MAKE(DsMakeSpnW, WCHAR, LPWSTR, lstrlenW, cmpw)
MAKE(DsMakeSpnA, char, LPSTR, lstrlenA, lstrcmpiA)
