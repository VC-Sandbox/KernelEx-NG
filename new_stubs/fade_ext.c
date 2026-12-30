/*
 * fade_ext.c - the first AnimateWindow(AW_BLEND) of a program must not freeze Windows 98 (build 215).
 *
 * For the fade, 16-bit USER calls up into USER32 while it holds the Win16 lock; USER32 does LoadLibrary("MSIMG32.DLL") +
 * GetProcAddress("AlphaBlend") the first time in each process and so needs the process's loader lock. A thread that runs a
 * DLL's start-up code has these locks the other way round (DllMain runs under the loader lock; USER and some registry calls take
 * the Win16 lock). Both wait for good, and because the Win16 lock is taken the whole desktop stands still. SharePoint Workspace
 * 2010 fades in its notifications while its other threads load DLLs: about one start in ten (both ring-0 and ring-3 stacks read
 * from the frozen VM; probes/fadelock.c does it every time).
 *
 * Before the program's first fade kexnt fades a tiny window of its own, off the screen, holding the loader lock from the start -
 * the same order as every DllMain. USER32 keeps the address of AlphaBlend, later fades load nothing.
 */
#include <windows.h>
#include "kexnt_common.h"

void kex_trace(const char *w, DWORD a, DWORD b, DWORD c, DWORD d);
typedef void (WINAPI *SYSLEVEL)(void *);

/* an export of KERNEL32 by ordinal (GetProcAddress refuses ordinals of KERNEL32 on Windows 9x) */
FARPROC kex_k32_ordinal(DWORD ord)
{
    BYTE *b = (BYTE *)GetModuleHandleA("KERNEL32.DLL"); IMAGE_NT_HEADERS32 *nt; IMAGE_EXPORT_DIRECTORY *x; DWORD rva;
    if (!b) return NULL;
    nt = (IMAGE_NT_HEADERS32 *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    if (!(rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress)) return NULL;
    x = (IMAGE_EXPORT_DIRECTORY *)(b + rva);
    if (ord < x->Base || ord - x->Base >= x->NumberOfFunctions) return NULL;
    rva = ((DWORD *)(b + x->AddressOfFunctions))[ord - x->Base];
    return rva ? (FARPROC)(b + rva) : NULL;
}

static LRESULT (WINAPI *g_def)(HWND, UINT, WPARAM, LPARAM);
static int (WINAPI *g_fill)(HDC, const RECT *, HBRUSH);
static HGDIOBJ (WINAPI *g_stock)(int);
static LRESULT CALLBACK fade_proc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == 0x0317 || m == 0x0318) {                    /* WM_PRINT, WM_PRINTCLIENT: must really draw, else AnimateWindow */
        RECT r = { 0, 0, 16, 16 };                       /* gives up with error 87 before it asks for AlphaBlend (measured) */
        g_fill((HDC)a, &r, (HBRUSH)g_stock(LTGRAY_BRUSH));
        return 1;
    }
    return g_def(w, m, a, b);
}

/* gdiguard_ext.c, before AnimateWindow with AW_BLEND */
void kex_fade_ready(void)
{
    static volatile LONG state;                          /* 0 not yet, 1 being done, 2 done */
    LONG was = InterlockedCompareExchange((LONG *)&state, 1, 0);
    BYTE *pdb, *lock; SYSLEVEL enter, leave; WNDCLASSA c; HWND w; HINSTANCE me; MEMORY_BASIC_INFORMATION mi; DWORD e;
    ATOM (WINAPI *reg)(const WNDCLASSA *); BOOL (WINAPI *unreg)(LPCSTR, HINSTANCE); BOOL (WINAPI *anim)(HWND, DWORD, DWORD); BOOL (WINAPI *destroy)(HWND);
    HWND (WINAPI *create)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
    if (was) { int i; for (i = 0; state == 1 && i < 200; i++) Sleep(10); return; }
    e = GetLastError();
    __asm__ volatile("movl %%fs:0x30, %0" : "=r"(pdb));
    if (GetVersion() < 0x80000000UL || !pdb) goto done;
    enter = (SYSLEVEL)kex_k32_ordinal(97); leave = (SYSLEVEL)kex_k32_ordinal(98);   /* _EnterSysLevel, _LeaveSysLevel */
    lock = pdb + 0x60;                                   /* the loader lock inside the process record; critical sections start with type 4 */
    if (!enter || !leave || IsBadReadPtr(lock, 24) || lock[0] != 4 || !VirtualQuery((LPCVOID)kex_fade_ready, &mi, sizeof(mi))) goto done;
    me = (HINSTANCE)mi.AllocationBase;
    *(FARPROC *)&reg = kex_sysproc("USER32.DLL", "RegisterClassA"); *(FARPROC *)&unreg = kex_sysproc("USER32.DLL", "UnregisterClassA");
    *(FARPROC *)&create = kex_sysproc("USER32.DLL", "CreateWindowExA"); *(FARPROC *)&destroy = kex_sysproc("USER32.DLL", "DestroyWindow");
    *(FARPROC *)&anim = kex_sysproc("USER32.DLL", "AnimateWindow"); *(FARPROC *)&g_def = kex_sysproc("USER32.DLL", "DefWindowProcA");
    *(FARPROC *)&g_fill = kex_sysproc("USER32.DLL", "FillRect"); *(FARPROC *)&g_stock = kex_sysproc("GDI32.DLL", "GetStockObject");
    if (!reg || !unreg || !create || !destroy || !anim || !g_def || !g_fill || !g_stock) goto done;
    memset(&c, 0, sizeof(c)); c.lpfnWndProc = fade_proc; c.hInstance = me; c.lpszClassName = "KexNG.Fade";
    enter(lock);
    if (reg(&c)) {
        if ((w = create(WS_EX_TOOLWINDOW, "KexNG.Fade", "", WS_POPUP, -64, -64, 16, 16, NULL, NULL, me, NULL)) != NULL) {
            BOOL ok = anim(w, 60, 0x00080000);
            kex_trace("first AW_BLEND of this process: AlphaBlend fetched under the loader lock (ok, MSIMG32)", (DWORD)ok, (DWORD)(ULONG_PTR)GetModuleHandleA("MSIMG32.DLL"), 0, 0);
            destroy(w);
        }
        unreg("KexNG.Fade", me);
    }
    leave(lock);
done:
    InterlockedExchange((LONG *)&state, 2);
    SetLastError(e);
}
