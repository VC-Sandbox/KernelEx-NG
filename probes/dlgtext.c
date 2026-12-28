/* dlgtext.c - DLGTEXT.EXE out {dll with dialogs}: results of SetDlgItemTextW / SetWindowTextW / WM_SETTEXT (TRUE on NT) and dialog creation.
 * i686-w64-mingw32-gcc -O2 -o DLGTEXT.EXE dlgtext.c -mwindows -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
static FILE *f; static int bad;
static INT_PTR CALLBACK dp(HWND h, UINT m, WPARAM w, LPARAM l) { return m == WM_INITDIALOG; }
static void ck(const char *n, int ok, long v) { fprintf(f, "%s %s (result %ld, error %lu)\n", ok ? "PASS" : "FAIL", n, v, GetLastError()); bad += !ok; }
static void texts(HWND d, int id, const char *k)
{
    WCHAR b[64]; char n[80]; static const WCHAR *t[3] = { L"Close", L"", L"\x4e2d\x6587" }; int i; LRESULT r;
    HWND c = GetDlgItem(d, id);
    for (i = 0; i < 3; i++) {
        SetLastError(0); r = SetDlgItemTextW(d, id, t[i]); sprintf(n, "SetDlgItemTextW %s text %d", k, i); ck(n, r != 0, r);
        SetLastError(0); r = SetWindowTextW(c, t[i]); sprintf(n, "SetWindowTextW %s text %d", k, i); ck(n, r != 0, r);
        SetLastError(0); r = SendMessageW(c, WM_SETTEXT, 0, (LPARAM)t[i]); sprintf(n, "WM_SETTEXT %s text %d", k, i); ck(n, r > 0, r);
        if (!i) { b[0] = 0; GetDlgItemTextW(d, id, b, 64); sprintf(n, "text read back %s", k); ck(n, !lstrcmpW(b, t[0]), lstrlenW(b)); }
    }
    SetLastError(0); r = SetDlgItemTextA(d, id, "Close"); sprintf(n, "SetDlgItemTextA %s", k); ck(n, r != 0, r);
    SetLastError(0); r = SetDlgItemTextW(d, 0x7777, L"x"); sprintf(n, "SetDlgItemTextW missing control gives 0 %s", k); ck(n, r == 0, r);
}
static BOOL CALLBACK en(HMODULE m, LPCWSTR t, LPWSTR id, LONG_PTR p)
{
    char n[80]; HRSRC r = FindResourceW(m, id, t); HWND d; SetLastError(0);
    d = CreateDialogIndirectParamW(m, (LPCDLGTEMPLATEW)LockResource(LoadResource(m, r)), NULL, dp, 0);
    sprintf(n, "create dialog %lx, instance = data file", (long)(ULONG_PTR)id); ck(n, d != NULL, (long)(ULONG_PTR)d);
    if (d) { HINSTANCE hi = (HINSTANCE)GetWindowLongW(d, GWL_HINSTANCE); fprintf(f, "  its instance %p\n", hi); }
    else {
        SetLastError(0); d = CreateDialogIndirectParamW(GetModuleHandleA(NULL), (LPCDLGTEMPLATEW)LockResource(LoadResource(m, r)), NULL, dp, 0);
        fprintf(f, "  with the program's instance: %p error %lu\n", d, GetLastError());
    }
    if (d && (ULONG_PTR)id == 0x7d0) { texts(d, 0x7d8, "button"); texts(d, 0x7da, "static"); { LRESULT q = SetWindowTextW(d, L"Edge"); ck("SetWindowTextW dialog", q != 0, q); } }
    if (d) DestroyWindow(d); return TRUE;
}
int WINAPI WinMain(HINSTANCE a, HINSTANCE b, LPSTR c, int s)
{
    HMODULE m; INITCOMMONCONTROLSEX ic = { sizeof ic, 0x4020 }; f = fopen(__argv[1], "w"); setvbuf(f, NULL, _IONBF, 0); InitCommonControlsEx(&ic);
    m = LoadLibraryExA(__argv[2], NULL, LOAD_LIBRARY_AS_DATAFILE); fprintf(f, "module %p\n", m);
    { HWND w = CreateWindowExW(0, L"STATIC", L"x", WS_POPUP, 0, 0, 9, 9, NULL, NULL, m, NULL); ck("CreateWindowExW, instance = data file", w != NULL, (long)(ULONG_PTR)w); if (w) DestroyWindow(w); }
    { HWND w; SetLastError(0); w = CreateDialogParamW(m, MAKEINTRESOURCEW(0x7e4), NULL, dp, 0); ck("CreateDialogParamW from the data file", w != NULL, (long)(ULONG_PTR)w); if (w) DestroyWindow(w); }
    EnumResourceNamesW(m, (LPCWSTR)RT_DIALOG, en, 0); fprintf(f, "failed %d\nend\n", bad); return bad;
}
