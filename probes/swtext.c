/* swtext.c - SWTEXT <out>: SetWindowTextW / GetWindowTextW on windows of a Unicode class (wndproc = DefWindowProcW,
 * as Office 2007's setup has), of an ANSI class, and on a dialog-less popup; return values and errors. */
#include <windows.h>
#include <stdio.h>
static LRESULT CALLBACK wpw(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static LRESULT CALLBACK wpa(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcA(h, m, w, l); }
static void one(FILE *o, const char *what, HWND h)
{
    WCHAR b[64]; BOOL r; LRESULT s;
    SetLastError(0xDEAD); r = SetWindowTextW(h, L"2007 Microsoft Office system");
    fprintf(o, "%s: hwnd %p SetWindowTextW %d err %lu", what, (void *)h, r, GetLastError());
    b[0] = 0; GetWindowTextW(h, b, 64); fprintf(o, " -> \"%ls\"", b);
    SetLastError(0xDEAD); s = SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"via WM_SETTEXT"); fprintf(o, "; SendMessageW(WM_SETTEXT) %ld err %lu", (long)s, GetLastError());
    SetLastError(0xDEAD); r = SetWindowTextA(h, "ansi title"); fprintf(o, "; SetWindowTextA %d\n", r);
}
int main(int argc, char **argv)
{
    FILE *o = fopen(argc > 1 ? argv[1] : "SWTEXT.TXT", "w"); WNDCLASSW cw = { 0 }; WNDCLASSA ca = { 0 };
    cw.lpfnWndProc = wpw; cw.hInstance = GetModuleHandleW(NULL); cw.lpszClassName = L"KxSwtW";
    ca.lpfnWndProc = wpa; ca.hInstance = GetModuleHandleA(NULL); ca.lpszClassName = "KxSwtA";
    fprintf(o, "RegisterClassW %u RegisterClassA %u\n", RegisterClassW(&cw), RegisterClassA(&ca));
    one(o, "W class, CreateWindowExW", CreateWindowExW(0, L"KxSwtW", L"x", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, cw.hInstance, NULL));
    one(o, "W class, empty initial title", CreateWindowExW(0, L"KxSwtW", NULL, WS_POPUP, 0, 0, 100, 100, NULL, NULL, cw.hInstance, NULL));
    one(o, "A class, CreateWindowExA", CreateWindowExA(0, "KxSwtA", "x", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, ca.hInstance, NULL));
    fclose(o); return 0;
}
