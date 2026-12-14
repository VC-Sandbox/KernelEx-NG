/* msftedit.c - KernelEx-NG MSFTEDIT.DLL (build 191): Rich Edit 4.1's DLL name for programs that load it, on top of a
 * Rich Edit that is installed.
 *
 * Windows XP SP1 and later ship MSFTEDIT.DLL (Rich Edit 4.1: CreateTextServices, the RICHEDIT50W window class); Windows
 * 98 has only RICHED20.DLL (Rich Edit 3.0). Office 2007's Groove loads MSFTEDIT.DLL for CreateTextServices
 * (GrooveTextTools), got nothing, and ended with GCError E_FAIL -> TerminateProcess. This DLL contains no Microsoft
 * code: it loads the Rich Edit that came with Office (Common Files\Microsoft Shared\OFFICE12, OFFICE14, OFFICE11
 * RICHED20.DLL, a newer Rich Edit than 4.1) or else Windows' own RICHED20.DLL, passes each export on to it, and
 * registers RICHEDIT50W as a copy of that Rich Edit's newest class if no such class exists.
 * Installed by KEXSETUP to SYSTEM only where no MSFTEDIT.DLL exists, so a program that ships its own copy in its folder
 * still loads that one (normal search order: the program's folder comes first). */
#include <windows.h>

static HMODULE g_re;
static char g_class[32];

static HMODULE load_rich_edit(void)
{
    static const char *const off[] = { "OFFICE12", "OFFICE14", "OFFICE11" };
    char base[MAX_PATH], path[MAX_PATH]; HKEY k; DWORD t, n = sizeof(base); int i; HMODULE h;
    base[0] = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion", 0, KEY_READ, &k) == ERROR_SUCCESS) {
        if (RegQueryValueExA(k, "CommonFilesDir", NULL, &t, (BYTE *)base, &n) != ERROR_SUCCESS || t != REG_SZ) base[0] = 0;
        RegCloseKey(k);
    }
    if (base[0])
        for (i = 0; i < 3; i++) {
            lstrcpynA(path, base, MAX_PATH - 48);
            lstrcatA(path, "\\Microsoft Shared\\"); lstrcatA(path, off[i]); lstrcatA(path, "\\RICHED20.DLL");
            if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES && (h = LoadLibraryA(path)) != NULL) return h;
        }
    return LoadLibraryA("RICHED20.DLL");
}

static FARPROC re_proc(const char *name)
{
    if (!g_re) g_re = load_rich_edit();
    return g_re ? GetProcAddress(g_re, name) : NULL;
}

/* RICHEDIT50W: a copy of the newest class the loaded Rich Edit registered (RichEdit60W from Office 2007, else
 * RichEdit20W). Registered with the ANSI API: Windows 98's window manager has no Unicode classes; the Rich Edit window
 * procedure behind it is the same one programs get under its own class name. */
static void alias_class(HINSTANCE self)
{
    static const char *const cand[] = { "RichEdit60W", "RichEdit50W", "RichEdit20W", "RichEdit20A" };
    WNDCLASSA wc; int i;
    if (GetClassInfoA(NULL, "RICHEDIT50W", &wc)) return;
    for (i = 0; i < 4; i++)
        if (GetClassInfoA(NULL, cand[i], &wc) || (g_re && GetClassInfoA((HINSTANCE)g_re, cand[i], &wc))) break;
    if (i == 4) return;
    lstrcpyA(g_class, "RICHEDIT50W");
    wc.hInstance = self; wc.lpszClassName = g_class; wc.style |= CS_GLOBALCLASS;
    RegisterClassA(&wc);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID res)
{
    (void)res;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(h);
        g_re = load_rich_edit();
        alias_class(h);
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_class[0]) UnregisterClassA(g_class, h);
        /* g_re stays loaded: Windows frees it with the process; freeing it here could pull it out under live windows */
    }
    return TRUE;
}

typedef HRESULT (WINAPI *T_CTS)(IUnknown *, void *, IUnknown **);
HRESULT WINAPI CreateTextServices(IUnknown *outer, void *host, IUnknown **out)
{
    T_CTS f = (T_CTS)(void *)re_proc("CreateTextServices");
    if (!f) { if (out) *out = NULL; return E_NOTIMPL; }
    return f(outer, host, out);
}
typedef HRESULT (WINAPI *T_STS)(IUnknown *);
HRESULT WINAPI ShutdownTextServices(IUnknown *ts)
{
    T_STS f = (T_STS)(void *)re_proc("ShutdownTextServices");
    return f ? f(ts) : E_NOTIMPL;
}
typedef void (WINAPI *T_RER)(void);
void WINAPI REExtendedRegisterClass(void)
{
    T_RER f = (T_RER)(void *)re_proc("REExtendedRegisterClass");
    if (f) f();
}
typedef LRESULT (WINAPI *T_WP)(HWND, UINT, WPARAM, LPARAM);
LRESULT WINAPI RichEditANSIWndProc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    T_WP f = (T_WP)(void *)re_proc("RichEditANSIWndProc");
    return f ? f(w, m, a, b) : DefWindowProcA(w, m, a, b);
}
LRESULT WINAPI RichEdit10ANSIWndProc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    T_WP f = (T_WP)(void *)re_proc("RichEdit10ANSIWndProc");
    return f ? f(w, m, a, b) : DefWindowProcA(w, m, a, b);
}

/* the interface IDs Rich Edit exports as data (public values from the Platform SDK headers) */
const GUID IID_ITextServices        = { 0x8d33f740, 0xcf58, 0x11ce, { 0xa8, 0x9d, 0x00, 0xaa, 0x00, 0x6c, 0xad, 0xc5 } };
const GUID IID_ITextHost            = { 0xc5bdd8d0, 0xd26e, 0x11ce, { 0xa8, 0x9e, 0x00, 0xaa, 0x00, 0x6c, 0xad, 0xc5 } };
const GUID IID_ITextHost2           = { 0x13e670f5, 0x1a5a, 0x11cf, { 0xab, 0xeb, 0x00, 0xaa, 0x00, 0xb6, 0x5e, 0xa1 } };
const GUID IID_IRichEditOle         = { 0x00020d00, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
const GUID IID_IRichEditOleCallback = { 0x00020d03, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
