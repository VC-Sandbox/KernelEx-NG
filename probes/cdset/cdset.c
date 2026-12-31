/* cdset.c - KernelEx's settings through the functions its tab uses.  cdset get PATH | set PATH CONF | reset PATH | tab PATH CONF (CONF - = default): what the KernelEx tab does on OK; output C:\CDSET.TXT */
#include "../../new_stubs/cdrule.h"
typedef void (*T_G)(const char *, char *, DWORD *); typedef void (*T_S)(const char *, const char *, DWORD); typedef void (*T_R)(const char *);
void entry(void)
{
    char *c = GetCommandLineA(), *a[4], conf[256], b[600]; int n = 0; DWORD f = 0, w; HANDLE h; HMODULE k = GetModuleHandleA("KERNELEX.DLL");
    if (!k) k = LoadLibraryA("KERNELEX.DLL");
    while (*c && n < 4) { while (*c == ' ') c++; if (!*c) break; a[n++] = c; while (*c && *c != ' ') c++; if (*c) *c++ = 0; }
    lstrcpyA(b, "usage\r\n");
    if (k && n >= 3) {
        T_G g = (T_G)(void *)GetProcAddress(k, "kexGetModuleSettings"); T_S s = (T_S)(void *)GetProcAddress(k, "kexSetModuleSettings"); T_R r = (T_R)(void *)GetProcAddress(k, "kexResetModuleSettings");
        if (a[1][0] == 's' && n == 4) s(a[2], a[3], 0); else if (a[1][0] == 'r') r(a[2]);
        else if (a[1][0] == 't' && n == 4) { BOOL def = a[3][0] == '-'; if (def) r(a[2]); else s(a[2], a[3], 0); if (cdr_remember(a[2], def ? NULL : a[3], 0)) cdr_helper(); }
        CharUpperA(a[2]); conf[0] = 0; g(a[2], conf, &f); wsprintfA(b, "%s %s: conf '%s' flags %lx\r\n", a[1], a[2], conf, f);
    }
    h = CreateFileA("C:\\CDSET.TXT", GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, b, lstrlenA(b), &w, NULL); CloseHandle(h);
    ExitProcess(0);
}
