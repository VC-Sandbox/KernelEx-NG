/* cwplen.c - WM_GETTEXTLENGTH of an EDIT through CallWindowProc: Windows' own, KernelEx-NG's A and W.
 * i686-w64-mingw32-gcc -O1 cwplen.c -o CWPLEN.EXE -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <stdio.h>
typedef LRESULT (WINAPI *T)(WNDPROC, HWND, UINT, WPARAM, LPARAM);
int main(int c, char **v)
{
    FILE *l = fopen(v[1], "w"); HWND w = CreateWindowExA(0, "EDIT", "abc", WS_POPUP, 0, 0, 50, 20, NULL, NULL, NULL, NULL); int i; HMODULE k = GetModuleHandleA("KEXNT.DLL");
    WNDPROC f[2]; T t[4]; const char *n[4] = { "import A", "import W", "kexnt A", "kexnt W" }; (void)c;
    f[0] = (WNDPROC)(ULONG_PTR)GetWindowLongA(w, GWL_WNDPROC); f[1] = (WNDPROC)(ULONG_PTR)GetWindowLongW(w, GWL_WNDPROC);
    t[0] = CallWindowProcA; t[1] = CallWindowProcW; t[2] = k ? (T)(void *)GetProcAddress(k, "CallWindowProcA") : NULL; t[3] = k ? (T)(void *)GetProcAddress(k, "CallWindowProcW") : NULL;
    fprintf(l, "procedure A %p W %p, SendMessage %ld\n", (void *)f[0], (void *)f[1], (long)SendMessageA(w, WM_GETTEXTLENGTH, 0, 0));
    for (i = 0; i < 4; i++) if (t[i]) { int j; for (j = 0; j < 2; j++) { char b[20] = ""; LRESULT r = t[i](f[j], w, WM_GETTEXTLENGTH, 0, 0), g = t[i](f[j], w, WM_GETTEXT, 8, (LPARAM)b);
        fprintf(l, "%-9s proc %c: length %ld (%08lx), text %ld \"%s\" %02x %02x %02x\n", n[i], j ? 'W' : 'A', (long)r, (long)r, (long)g, b, (BYTE)b[0], (BYTE)b[1], (BYTE)b[2]); } }
    fclose(l); return 0;
}
