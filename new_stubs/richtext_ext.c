/* richtext_ext.c (build NEXT) - the text of a Unicode rich edit control.
 *
 * RICHED20.DLL (Windows 98's and Office 2010's) registers its class RichEdit20W on Windows 98 with RegisterClassA, but the class's procedure
 * takes and gives UTF-16 in WM_SETTEXT, WM_GETTEXT and EM_REPLACESEL. On NT the class is a Unicode one and USER32 converts for the ANSI
 * functions. Here nobody does, and KernelEx's Unicode layer converts to ANSI because the window is not known as Unicode: whatever function
 * sets the text, the control reads ANSI bytes as UTF-16 (measured, probes/richtext.c: "server" -> 73 65 72 76 ..; reading gives "???").
 * Outlook 2010's OLMAPI32.DLL fills the page "Microsoft Exchange" (after a refused "Check Name") that way: server and mailbox name were garbage.
 * So the text messages go through EM_SETTEXTEX, EM_GETTEXTEX and EM_GETTEXTLENGTHEX, which name their code page and which no layer touches, when
 *   - the control is a RichEdit20W of this process, or of a class made from it (Office 2010: RichEdit20WPT),
 *   - its window procedure is the rich edit DLL's own. With a procedure of the program in front the message goes its normal way: KernelEx's
 *     Unicode layer hands a Unicode procedure UTF-16 and CallWindowProcW passes that on to the control, so nothing is damaged there; an
 *     ANSI procedure gets ANSI text as it expects (what the control then makes of it is as it always was), and
 *   - the caller is a module built for Windows NT 5 or later, and not a rich edit DLL itself (it exports CreateTextServices). A program made for
 *     Windows 9x may know what the control wants there and passes UTF-16 to SendMessageA.
 * A control without these messages (Rich Edit 2.0) is left as it was, and so is RTF, which the control recognises by its first bytes. Clearing the
 * text or a selection with an empty string: the message itself with an empty UTF-16 string, right for every version (the ANSI one
 * is a byte short: Rich Edit 2.0 kept garbage).
 */
#include "kexnt_common.h"
FARPROC kex_sysproc(const char *dll, const char *name);     /* gdiguard_ext.c */
typedef struct { DWORD flags; UINT cp; } SETTX;                                             /* SETTEXTEX, richedit.h */
typedef struct { DWORD cb, flags; UINT cp; LPCSTR def; LPBOOL used; } GETTX;                /* GETTEXTEX */
typedef struct { DWORD flags; UINT cp; } GETLX;                                             /* GETTEXTLENGTHEX */
#define EM_SETTEXTEX_ (WM_USER + 97)
#define EM_GETTEXTEX_ (WM_USER + 94)
#define EM_GETTEXTLENGTHEX_ (WM_USER + 95)
#define U(f, T) static T f; if (!f && !(f = (T)(void *)kex_sysproc("USER32.DLL", #f))) return 0

static BYTE *module_of(const void *p)
{
    MEMORY_BASIC_INFORMATION m;
    return VirtualQuery(p, &m, sizeof(m)) ? (BYTE *)m.AllocationBase : NULL;
}
static int applies(HWND w, void *caller)
{
    typedef int (WINAPI *T_CN)(HWND, LPSTR, int); typedef DWORD (WINAPI *T_TP)(HWND, LPDWORD);
    typedef LONG (WINAPI *T_WL)(HWND, int); char n[32]; DWORD pid = 0; BYTE *b; const IMAGE_NT_HEADERS *nt;
    U(GetClassNameA, T_CN); U(GetWindowThreadProcessId, T_TP); U(GetWindowLongA, T_WL);
    if (!w || GetClassNameA(w, n, sizeof(n)) < 11) return 0;
    n[11] = 0; if (lstrcmpiA(n, "RichEdit20W")) return 0;
    if (!GetWindowThreadProcessId(w, &pid) || pid != GetCurrentProcessId()) return 0;
    if (!(b = module_of((const void *)(ULONG_PTR)GetWindowLongA(w, GWL_WNDPROC))) || IsBadReadPtr(b, 2) || *(WORD *)b != IMAGE_DOS_SIGNATURE || !GetProcAddress((HMODULE)b, "CreateTextServices")) return 0;
    if (!(b = module_of(caller))) return 0;
    if (IsBadReadPtr(b, sizeof(IMAGE_DOS_HEADER)) || ((IMAGE_DOS_HEADER *)b)->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (const IMAGE_NT_HEADERS *)(b + ((IMAGE_DOS_HEADER *)b)->e_lfanew);
    return !IsBadReadPtr(nt, sizeof(*nt)) && nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.MajorSubsystemVersion >= 5
        && !GetProcAddress((HMODULE)b, "CreateTextServices");
}
/* returns 1 when the message was done here, its result in *out */
int kex_rich_text(HWND w, UINT m, WPARAM wp, LPARAM lp, BOOL wide, void *caller, DWORD *out)
{
    typedef LRESULT (WINAPI *T_SM)(HWND, UINT, WPARAM, LPARAM); WCHAR *t = NULL; DWORD le; int n, r = 0; HANDLE hp;
    if (m != WM_SETTEXT && m != WM_GETTEXT && m != WM_GETTEXTLENGTH && m != EM_REPLACESEL) return 0;
    if ((m == WM_SETTEXT || m == EM_REPLACESEL) && !lp) return 0;
    if (!applies(w, caller)) return 0;
    {   U(SendMessageA, T_SM);
        hp = GetProcessHeap(); le = GetLastError();
        if (m == WM_SETTEXT || m == EM_REPLACESEL) {
            SETTX s; const WCHAR *src = (const WCHAR *)lp; char head[6]; int k;
            for (k = 0; k < 5 && (head[k] = wide ? (char)((const WCHAR *)lp)[k] : ((const char *)lp)[k]) != 0; k++) ;
            head[k] = 0;
            if (!k) { r = 1; *out = (DWORD)SendMessageA(w, m, wp, (LPARAM)L""); if (m == WM_SETTEXT) *out = 1; SetLastError(le); return r; }
            if (!lstrcmpA(head, "{\\rtf") || !lstrcmpA(head, "{urtf")) return 0;
            s.flags = m == WM_SETTEXT ? 0 : (wp ? 1 : 0) | 2;                                   /* ST_DEFAULT; ST_KEEPUNDO | ST_SELECTION */
            s.cp = 1200;
            if (!wide) {
                n = MultiByteToWideChar(CP_ACP, 0, (LPCSTR)lp, -1, NULL, 0);
                if (n <= 0 || !(t = (WCHAR *)HeapAlloc(hp, 0, n * 2))) return 0;
                MultiByteToWideChar(CP_ACP, 0, (LPCSTR)lp, -1, t, n); src = t;
            }
            r = SendMessageA(w, EM_SETTEXTEX_, (WPARAM)&s, (LPARAM)src) != 0;
            *out = m == WM_SETTEXT;
        } else {
            GETLX l; GETTX g; LRESULT c; int room = !wp ? 0 : wp > 0x4000000 ? 0x4000000 : (int)wp - 1;       /* a program may pass -1 */
            l.flags = 1 | 2 | 8; l.cp = 1200;                                                   /* GTL_USECRLF | GTL_PRECISE | GTL_NUMCHARS */
            c = SendMessageA(w, EM_GETTEXTLENGTHEX_, (WPARAM)&l, 0);
            if (c >= 0 && c < 0x4000000 && (t = (WCHAR *)HeapAlloc(hp, HEAP_ZERO_MEMORY, (c + 2) * 2)) != NULL) {
                g.cb = (c + 1) * 2; g.flags = 1; g.cp = 1200; g.def = NULL; g.used = NULL;      /* GT_USECRLF */
                n = c ? (int)SendMessageA(w, EM_GETTEXTEX_, (WPARAM)&g, (LPARAM)t) : 0;
                r = n > 0 || !c;                                                                /* 0: a control that does not know the message */
                if (r && m == WM_GETTEXTLENGTH) *out = wide ? n : WideCharToMultiByte(CP_ACP, 0, t, n, NULL, 0, NULL, NULL);
                else if (r && (!wp || !lp)) *out = 0;
                else if (r && wide) { if (n > room) n = room; memcpy((WCHAR *)lp, t, n * 2); ((WCHAR *)lp)[n] = 0; *out = n; }
                else if (r) {
                    int k; char *o = (char *)lp;
                    k = WideCharToMultiByte(CP_ACP, 0, t, n, NULL, 0, NULL, NULL);
                    while (k > room) { n -= k - room > 1 ? (k - room + 1) / 2 : 1; k = n > 0 ? WideCharToMultiByte(CP_ACP, 0, t, n, NULL, 0, NULL, NULL) : 0; }
                    if (k) WideCharToMultiByte(CP_ACP, 0, t, n, o, k, NULL, NULL);
                    o[k] = 0; *out = k;
                }
            }
        }
    }
    if (t) HeapFree(hp, 0, t);
    if (r) SetLastError(le);
    return r;
}
/* the functions built on these messages. kind: 0 SendMessage, 1 SendDlgItemMessage, 2 SetWindowText, 3 GetWindowText, 4 GetWindowTextLength, 5 SetDlgItemText, 6 GetDlgItemText */
int kex_rich_text_call(int kind, const DWORD *a, BOOL wide, void *caller, DWORD *out)
{
    typedef HWND (WINAPI *T_GDI)(HWND, int); HWND w = (HWND)(ULONG_PTR)a[0]; UINT m;
    U(GetDlgItem, T_GDI);
    if (kind == 0) return kex_rich_text(w, a[1], a[2], (LPARAM)a[3], wide, caller, out);
    if (kind == 1) { m = a[2]; if (m != WM_SETTEXT && m != WM_GETTEXT && m != WM_GETTEXTLENGTH && m != EM_REPLACESEL) return 0; }
    if (kind == 1 || kind >= 5) w = GetDlgItem(w, (int)a[1]);
    switch (kind) {
    case 1: return kex_rich_text(w, a[2], a[3], (LPARAM)a[4], wide, caller, out);
    case 2: return kex_rich_text(w, WM_SETTEXT, 0, (LPARAM)a[1], wide, caller, out);
    case 3: return kex_rich_text(w, WM_GETTEXT, a[2], (LPARAM)a[1], wide, caller, out);
    case 4: return kex_rich_text(w, WM_GETTEXTLENGTH, 0, 0, wide, caller, out);
    case 5: return kex_rich_text(w, WM_SETTEXT, 0, (LPARAM)a[2], wide, caller, out);
    case 6: return kex_rich_text(w, WM_GETTEXT, a[3], (LPARAM)a[2], wide, caller, out);
    }
    return 0;
}
