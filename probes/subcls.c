/* subcls.c - SUBCLS.EXE > out: COMCTL32's window subclass functions by name and by ordinal (410-413). Office 2010's MSO.DLL
 * asks GetProcAddress(comctl32, "SetWindowSubclass"); Windows 98's COMCTL32 5.81 exports them by ordinal only, so MSO could
 * not subclass Word's window and never drew its own title bar. Then a real subclass round trip through the name.
 * Build as 4.0 (Windows 98's own GetProcAddress) and 6.0 (kexnt). */
#include <windows.h>
#include <stdio.h>
typedef BOOL (WINAPI *T_SWS)(HWND, void *, UINT_PTR, DWORD_PTR);
typedef BOOL (WINAPI *T_RWS)(HWND, void *, UINT_PTR);
typedef LRESULT (WINAPI *T_DSP)(HWND, UINT, WPARAM, LPARAM);
static T_DSP dsp; static int seen;
static LRESULT CALLBACK sub(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR data)
{
    if (m == WM_USER + 7) { seen = (int)data; return 77; }
    return dsp(h, m, w, l);
}
int main(void)
{
    static const char *nm[] = { "SetWindowSubclass", "GetWindowSubclass", "RemoveWindowSubclass", "DefSubclassProc" };
    HMODULE c = LoadLibraryA("comctl32.dll"); int i; HWND w; T_SWS sws; T_RWS rws; LRESULT r;
    for (i = 0; i < 4; i++)
        printf("%-22s by name %p  by ordinal %d %p\n", nm[i], (void *)GetProcAddress(c, nm[i]), 410 + i, (void *)GetProcAddress(c, (LPCSTR)(ULONG_PTR)(410 + i)));
    sws = (T_SWS)(void *)GetProcAddress(c, "SetWindowSubclass"); rws = (T_RWS)(void *)GetProcAddress(c, "RemoveWindowSubclass");
    dsp = (T_DSP)(void *)GetProcAddress(c, "DefSubclassProc");
    w = CreateWindowA("STATIC", "t", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (sws && rws && dsp && w) {
        printf("SetWindowSubclass %d\n", sws(w, (void *)sub, 1, 42));
        r = SendMessageA(w, WM_USER + 7, 0, 0);
        printf("message through the subclass: result %ld data %d (77/42 expected)\n", (long)r, seen);
        printf("RemoveWindowSubclass %d\n", rws(w, (void *)sub, 1));
    } else printf("round trip skipped (names not found)\n");
    return 0;
}
