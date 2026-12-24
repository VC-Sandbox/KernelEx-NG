/* richsub.c LOG [DLL]: a RichEdit20W control with procedures of the program in front: does each see the text messages, in its own encoding, and does the
 * control get and give the right text? Default RICHED20.DLL. Exit code: wrong answers. An ANSI procedure in the chain costs the characters ANSI cannot
 * hold, as on Windows NT. comctl32's chain does not see the messages on Windows 98 (kexnt: richtext_ext.c).
 * i686-w64-mingw32-gcc -O1 -w -o richsub.exe richsub.c -Wl,--major-subsystem-version,5 */
#include <windows.h>
#include <richedit.h>
#include <stdio.h>
static FILE *f;
/* not lstrcmpW: KernelEx's compares by way of ANSI */
static int differs(const WCHAR *a, const WCHAR *b) { while (*a && *a == *b) a++, b++; return *a != *b; }
 static WNDPROC o1, o2; static int seen1, seen2, bad, badc, change, texts; static WCHAR got1[64], got2[64];
static LRESULT (WINAPI *dsp)(HWND, UINT, WPARAM, LPARAM);
#define TX(m) ((m) == WM_SETTEXT || (m) == EM_REPLACESEL || (m) == WM_GETTEXT || (m) == WM_GETTEXTLENGTH)
#define ST(m, l) (((m) == WM_SETTEXT || (m) == EM_REPLACESEL) && (l))
static LRESULT CALLBACK pw1(HWND h, UINT m, WPARAM w, LPARAM l) { if (TX(m)) seen1++; if (ST(m, l)) { lstrcpynW(got1, (LPCWSTR)l, 60); if (change) return CallWindowProcW(o1, h, m, w, (LPARAM)L"\x4e00 changed"); } return CallWindowProcW(o1, h, m, w, l); }
static LRESULT CALLBACK pa1(HWND h, UINT m, WPARAM w, LPARAM l) { if (TX(m)) seen1++; if (ST(m, l)) { MultiByteToWideChar(CP_ACP, 0, (LPCSTR)l, -1, got1, 60); if (change) return CallWindowProcA(o1, h, m, w, (LPARAM)"changed"); } return CallWindowProcA(o1, h, m, w, l); }
static LRESULT CALLBACK pw2(HWND h, UINT m, WPARAM w, LPARAM l) { if (TX(m)) seen2++; if (ST(m, l)) lstrcpynW(got2, (LPCWSTR)l, 60); return CallWindowProcW(o2, h, m, w, l); }
static LRESULT CALLBACK pa2(HWND h, UINT m, WPARAM w, LPARAM l) { if (TX(m)) seen2++; if (ST(m, l)) MultiByteToWideChar(CP_ACP, 0, (LPCSTR)l, -1, got2, 60); return CallWindowProcA(o2, h, m, w, l); }
static LRESULT CALLBACK cc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR i, DWORD_PTR d) { if (TX(m)) seen1++; return dsp(h, m, w, l); }
static LRESULT CALLBACK cbt(int c, WPARAM w, LPARAM l) { char n[40]; if (c == HCBT_CREATEWND && !o1 && GetClassNameA((HWND)w, n, 40) && !strncmp(n, "RichEdit20W", 11)) o1 = (WNDPROC)SetWindowLongW((HWND)w, GWL_WNDPROC, (LONG)pw1); return CallNextHookEx(NULL, c, w, l); }
static void hold(HWND h, WCHAR *b) { GETTEXTEX g = { 120, GT_DEFAULT, 1200, NULL, NULL }; memset(b, 0, 128); SendMessageA(h, EM_GETTEXTEX, (WPARAM)&g, (LPARAM)b); }
static void hx(const WCHAR *s) { int i; for (i = 0; s[i] && i < 12; i++) fprintf(f, " %04x", s[i]); if (!i) fprintf(f, " -"); }
static void wrong(const char *w, const WCHAR *is, const WCHAR *want) { bad++; if (badc++ < 6) { fprintf(f, "    WRONG %s:", w); hx(is); fprintf(f, "  expected"); hx(want); fprintf(f, "\n"); } }
static void lossy(const WCHAR *s, WCHAR *d) { char a[128]; WideCharToMultiByte(CP_ACP, 0, s, -1, a, 128, NULL, NULL); MultiByteToWideChar(CP_ACP, 0, a, -1, d, 64); }
/* enc1, enc2: 0 none, 1 Unicode, 2 ANSI, 3 comctl32; enc2 is the outer one */
static void run(const char *name, HWND h, int enc1, int enc2)
{
    static const WCHAR *T[] = { L"server", L"\x4e00\x4e8c\x4e09", L"\x3000indent", L"\x0100" L"dams", L"\x0400\x0401", L"\x017b" L"\\rtf x", L"\xe4\xf6\xfc \x20ac", L"{x}", L"a\x4e00z" }; int t, k, before = bad;
    badc = 0; if (!h) { fprintf(f, "  %-52s no window\n", name); bad++; return; }
    for (t = 0; t < 9; t++) for (k = 0; k < 6; k++) {
        WCHAR w[64], c[64], r[64]; char a[128], ra[128], what[60]; int n, set1, any = enc1 == 2 || enc2 == 2; static const char *K[] = { "SetWindowTextW", "SetWindowTextA", "WM_SETTEXT W", "WM_SETTEXT A", "EM_REPLACESEL W", "EM_REPLACESEL A" };
        if (k & 1) { lossy(T[t], w); if (differs(w, T[t])) continue; }     /* the A functions: only text ANSI can hold */
        if (any) lossy(T[t], w); else lstrcpyW(w, T[t]);
        WideCharToMultiByte(CP_ACP, 0, T[t], -1, a, 128, NULL, NULL); sprintf(what, "%s, text %d", K[k], t); texts++; SendMessageA(h, EM_SETSEL, 0, -1); seen1 = seen2 = 0; got1[0] = got2[0] = 0;
        switch (k) { case 0: SetWindowTextW(h, T[t]); break; case 1: SetWindowTextA(h, a); break; case 2: SendMessageW(h, WM_SETTEXT, 0, (LPARAM)T[t]); break; case 3: SendMessageA(h, WM_SETTEXT, 0, (LPARAM)a); break; case 4: SendMessageW(h, EM_REPLACESEL, 0, (LPARAM)T[t]); break; case 5: SendMessageA(h, EM_REPLACESEL, 0, (LPARAM)a); }
        set1 = seen1; hold(h, c);
        if (enc2) { if (seen2 != 1) { sprintf(ra, "%s: outer procedure called %d times", what, seen2); wrong(ra, L"", L""); } if (enc2 == 1 ? differs(got2, T[t]) : 0) { sprintf(ra, "%s: outer procedure got", what); wrong(ra, got2, T[t]); } }
        if (enc1 == 1 || enc1 == 2) { if (set1 != 1) { sprintf(ra, "%s: procedure called %d times", what, set1); wrong(ra, L"", L""); } if (differs(got1, w)) { sprintf(ra, "%s: procedure got", what); wrong(ra, got1, w); } }
        if (change) { if (enc1 == 2) lstrcpyW(w, L"changed"); else lstrcpyW(w, L"\x4e00 changed"); }
        if (differs(c, w)) { sprintf(ra, "%s: control holds", what); wrong(ra, c, w); }
        seen1 = 0; memset(r, 0, sizeof r); n = GetWindowTextW(h, r, 60); if (n != lstrlenW(w) || differs(r, w)) { sprintf(ra, "%s: GetWindowTextW %d", what, n); wrong(ra, r, w); } if ((enc1 == 1 || enc1 == 2) && !seen1) { sprintf(ra, "%s: GetWindowTextW not seen", what); wrong(ra, L"", L""); }
        memset(r, 0, sizeof r); n = (int)SendMessageW(h, WM_GETTEXT, 60, (LPARAM)r); if (n != lstrlenW(w) || differs(r, w)) { sprintf(ra, "%s: WM_GETTEXT W %d", what, n); wrong(ra, r, w); }
        { char e[128]; WCHAR x[64], y[64]; WideCharToMultiByte(CP_ACP, 0, w, -1, e, 128, NULL, NULL); memset(ra, 0, sizeof ra); n = GetWindowTextA(h, ra, 100); if (n != (int)strlen(e) || strcmp(ra, e)) { MultiByteToWideChar(CP_ACP, 0, ra, -1, x, 64); MultiByteToWideChar(CP_ACP, 0, e, -1, y, 64); sprintf(a, "%s: GetWindowTextA %d", what, n); wrong(a, x, y); } }
        if (GetWindowTextLengthW(h) < lstrlenW(w) || GetWindowTextLengthW(h) > lstrlenW(w) + 2) { sprintf(ra, "%s: GetWindowTextLengthW %d", what, GetWindowTextLengthW(h)); wrong(ra, L"", w); }
        if (GetWindowTextLengthA(h) < lstrlenW(w)) { sprintf(ra, "%s: GetWindowTextLengthA %d", what, GetWindowTextLengthA(h)); wrong(ra, L"", w); }
        memset(r, 0x55, sizeof r); n = GetWindowTextW(h, r, 3); if (n != 2 || memcmp(r, w, 4) || r[2] || r[3] != 0x5555) { sprintf(ra, "%s: three characters of room %d", what, n); wrong(ra, r, w); }
    }
    { WCHAR c[64]; char rt[] = "{\\rtf1\\ansi {\\b bold} text}"; int l; if (!change) { SetWindowTextA(h, "x"); SetWindowTextA(h, ""); hold(h, c); if (c[0]) wrong("clear A", c, L""); SetWindowTextA(h, "x"); SetWindowTextW(h, L""); hold(h, c); if (c[0]) wrong("clear W", c, L""); SetWindowTextA(h, rt); hold(h, c); l = lstrlenW(c); fprintf(f, "  %-52s %s   (RTF: %d characters)\n", name, bad == before ? "right" : "WRONG", l); } else fprintf(f, "  %-52s %s\n", name, bad == before ? "right" : "WRONG"); }
    if (badc > 6) fprintf(f, "    and %d more\n", badc - 6); fflush(f); DestroyWindow(h); o1 = o2 = NULL; change = 0;
}
#define MK(c) CreateWindowExA(0, c, "", WS_OVERLAPPEDWINDOW | ES_MULTILINE, 0, 0, 300, 100, NULL, NULL, GetModuleHandleA(NULL), NULL)
#define SUBW(o, h, p) o = (WNDPROC)SetWindowLongW(h, GWL_WNDPROC, (LONG)p)
#define SUBA(o, h, p) o = (WNDPROC)SetWindowLongA(h, GWL_WNDPROC, (LONG)p)
int main(int argc, char **v)
{
    HWND h; WNDCLASSW cw; WNDCLASSA ca, cb; HMODULE c = LoadLibraryA("COMCTL32.DLL"), m; BOOL (WINAPI *sws)(HWND, void *, UINT_PTR, DWORD_PTR); HHOOK k; SetErrorMode(SEM_NOGPFAULTERRORBOX); f = fopen(argc > 1 ? v[1] : "C:\\RICHSUB.LOG", "a"); m = LoadLibraryA(argc > 2 ? v[2] : "RICHED20.DLL");
    fprintf(f, "%s %p\n", argc > 2 ? v[2] : "RICHED20.DLL", m); memset(&ca, 0, sizeof ca); memset(&cb, 0, sizeof cb); GetClassInfoA(NULL, "RichEdit20W", &ca); GetClassInfoA(NULL, "RichEdit20A", &cb); fprintf(f, "  procedures: RichEdit20W %p, RichEdit20A %p\n", ca.lpfnWndProc, cb.lpfnWndProc);
    run("no procedure in front", MK("RichEdit20W"), 0, 0);
    h = MK("RichEdit20W"); SUBW(o1, h, pw1); run("Unicode", h, 1, 0);
    h = MK("RichEdit20W"); SUBA(o1, h, pa1); run("ANSI", h, 2, 0);
    h = MK("RichEdit20W"); SUBW(o1, h, pw1); SUBW(o2, h, pw2); run("Unicode in front of Unicode", h, 1, 1);
    h = MK("RichEdit20W"); SUBW(o1, h, pw1); SUBA(o2, h, pa2); run("ANSI in front of Unicode", h, 1, 2);
    h = MK("RichEdit20W"); SUBA(o1, h, pa1); SUBW(o2, h, pw2); run("Unicode in front of ANSI", h, 2, 1);
    h = MK("RichEdit20W"); SUBA(o1, h, pa1); SUBA(o2, h, pa2); run("ANSI in front of ANSI", h, 2, 2);
    h = MK("RichEdit20W"); SUBW(o1, h, pw1); change = 1; run("Unicode, changes the text", h, 1, 0);
    h = MK("RichEdit20W"); SUBA(o1, h, pa1); change = 1; run("ANSI, changes the text", h, 2, 0);
    k = SetWindowsHookExA(WH_CBT, cbt, NULL, GetCurrentThreadId()); h = CreateWindowExW(0, L"RichEdit20W", L"", WS_OVERLAPPEDWINDOW | ES_MULTILINE, 0, 0, 300, 100, NULL, NULL, GetModuleHandleA(NULL), NULL); UnhookWindowsHookEx(k); run("Unicode, set while the window is made", h, 1, 0);
    memset(&cw, 0, sizeof cw); GetClassInfoW(NULL, L"RichEdit20W", &cw); o1 = cw.lpfnWndProc; cw.lpfnWndProc = pw1; cw.lpszClassName = L"MyRichW"; cw.lpszMenuName = NULL; cw.hInstance = GetModuleHandleA(NULL); cw.style &= ~CS_GLOBALCLASS; RegisterClassW(&cw); run("class of the program \"MyRichW\", Unicode", MK("MyRichW"), 1, 0);
    memset(&cw, 0, sizeof cw); GetClassInfoW(NULL, L"RichEdit20W", &cw); o1 = cw.lpfnWndProc; cw.lpfnWndProc = pw1; cw.lpszClassName = L"RichEdit20W_X"; cw.lpszMenuName = NULL; cw.hInstance = GetModuleHandleA(NULL); cw.style &= ~CS_GLOBALCLASS; RegisterClassW(&cw); run("class of the program \"RichEdit20W_X\", Unicode", MK("RichEdit20W_X"), 1, 0);
    memset(&ca, 0, sizeof ca); GetClassInfoA(NULL, "RichEdit20W", &ca); o1 = ca.lpfnWndProc; ca.lpfnWndProc = pa1; ca.lpszClassName = "MyRichA"; ca.lpszMenuName = NULL; ca.hInstance = GetModuleHandleA(NULL); ca.style &= ~CS_GLOBALCLASS; RegisterClassA(&ca); run("class of the program \"MyRichA\", ANSI", MK("MyRichA"), 2, 0);
    sws = (void *)GetProcAddress(c, (LPCSTR)410); dsp = (void *)GetProcAddress(c, (LPCSTR)413); if (sws && dsp) { h = MK("RichEdit20W"); sws(h, cc, 1, 0); run("comctl32 SetWindowSubclass", h, 3, 0); h = MK("RichEdit20W"); sws(h, cc, 1, 0); SUBW(o2, h, pw2); run("Unicode in front of comctl32's", h, 3, 1); }
    fprintf(f, "%d texts, %d wrong\n", texts, bad); fclose(f); return bad;
}
