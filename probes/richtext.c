/* richtext.c: text set in and read from a RichEdit20W control with the ANSI and the Unicode functions (kexnt: richtext_ext.c).
 * gcc -O1 -o richtext.exe richtext.c -luser32 -lgdi32 -Wl,--major-subsystem-version,5
 * richtext LOG [DLL [1]]    default RICHED20.DLL; 1: a class made from RichEdit20W, as Office 2010 does; exit code: number of wrong answers. Right on Windows NT: 0. */
#include <windows.h>
#include <richedit.h>
#include <stdio.h>
static FILE *o; static int bad, all;
static BOOL CALLBACK dlg(HWND h, UINT m, WPARAM w, LPARAM l) { (void)h; (void)m; (void)w; (void)l; return FALSE; }
static void look(HWND d, HWND h, const char *how, const WCHAR *want)
{
    char a[64], b[64], c[64]; WCHAR w[64], w2[64]; int n[8], i, ok; char wa[64];
    WideCharToMultiByte(CP_ACP, 0, want, -1, wa, 64, NULL, NULL); i = lstrlenW(want);
    n[0] = GetWindowTextA(h, a, 64); n[1] = GetWindowTextW(h, w, 64); n[2] = GetWindowTextLengthA(h); n[3] = GetWindowTextLengthW(h);
    n[4] = (int)SendMessageA(h, WM_GETTEXT, 64, (LPARAM)b); n[5] = (int)SendMessageW(h, WM_GETTEXT, 64, (LPARAM)w2); n[6] = (int)GetDlgItemTextA(d, 100, c, 4); n[7] = (int)SendDlgItemMessageA(d, 100, WM_GETTEXTLENGTH, 0, 0);
    ok = !lstrcmpA(a, wa) && !lstrcmpW(w, want) && !lstrcmpA(b, wa) && !lstrcmpW(w2, want) && n[0] == i && n[1] == i && n[2] >= i && n[3] >= i && n[4] == i && n[5] == i && n[7] >= i && n[6] == (i < 3 ? i : 3) && !memcmp(c, wa, n[6]) && !c[n[6]];
    all++; if (!ok) bad++;
    fprintf(o, "%s %-28s A \"%s\" %d %d  W %02x%02x.. %d %d  WM %d %d  item \"%s\" %d\n", ok ? "ok   " : "WRONG", how, a, n[0], n[2], w[0], w[1], n[1], n[3], n[4], n[5], c, n[7]);
}
int main(int argc, char **argv)
{
    static DWORD t[64]; DLGTEMPLATE *T = (void *)t; WCHAR *q; DLGITEMTEMPLATE *I; HWND d, h; int k; static const WCHAR u[] = L"\x00fc" L"nit"; HMODULE m = LoadLibraryA(argc > 2 ? argv[2] : "RICHED20.DLL");
    o = fopen(argv[1], "a"); T->style = WS_POPUP; T->cdit = 1; T->cx = T->cy = 100; q = (WCHAR *)(T + 1) + 3; q = (WCHAR *)(((ULONG_PTR)q + 3) & ~(ULONG_PTR)3); I = (void *)q; I->style = WS_CHILD; I->cx = 50; I->cy = 12; I->id = 100; memcpy(I + 1, L"RichEdit20W", 24);
    if (argc > 3) { WNDCLASSW c; GetClassInfoW(NULL, L"RichEdit20W", &c); c.lpszClassName = L"RichEdit20WPT"; c.hInstance = GetModuleHandleA(NULL); fprintf(o, "derived class %x\n", RegisterClassW(&c)); memcpy(I + 1, L"RichEdit20WPT", 28); }
    for (k = 0; k < 2; k++) {
        d = k ? CreateDialogIndirectParamW(GetModuleHandleA(NULL), T, NULL, dlg, 0) : CreateDialogIndirectParamA(GetModuleHandleA(NULL), T, NULL, dlg, 0); h = d ? GetDlgItem(d, 100) : NULL; fprintf(o, "dialog %c %p control %p dll %p\n", k ? 'W' : 'A', d, h, m); if (!h) { bad++; continue; }
        fprintf(o, "set %d\n", SetWindowTextA(h, "server")); look(d, h, "SetWindowTextA", L"server");
        SetWindowTextW(h, u); look(d, h, "SetWindowTextW", u); SetDlgItemTextA(d, 100, "mailbox"); look(d, h, "SetDlgItemTextA", L"mailbox"); SetDlgItemTextW(d, 100, u); look(d, h, "SetDlgItemTextW", u);
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"server"); look(d, h, "WM_SETTEXT A", L"server"); SendMessageW(h, WM_SETTEXT, 0, (LPARAM)u); look(d, h, "WM_SETTEXT W", u);
        SendDlgItemMessageA(d, 100, WM_SETTEXT, 0, (LPARAM)"x"); look(d, h, "WM_SETTEXT item A", L"x"); SetWindowTextA(h, ""); look(d, h, "empty", L"");
        SendMessageA(h, EM_REPLACESEL, 0, (LPARAM)"ab"); SendMessageW(h, EM_REPLACESEL, 1, (LPARAM)L"cd"); look(d, h, "EM_REPLACESEL A, W", L"abcd");
        SendMessageA(h, EM_SETSEL, 1, 3); SendMessageA(h, EM_REPLACESEL, 1, (LPARAM)"-"); look(d, h, "EM_REPLACESEL in the middle", L"a-d"); SendMessageA(h, EM_UNDO, 0, 0); look(d, h, "undone", L"abcd");
        DestroyWindow(d);
    }
    fprintf(o, "%d of %d wrong\n", bad, all); fclose(o); return bad;
}
