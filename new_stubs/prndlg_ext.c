/*
 * prndlg_ext.c - the common print dialogs for modern programs (build NEXT).
 *
 *   PrintDlgA/W, PageSetupDlgA/W   Windows' own dialogs. The DEVMODE they return carries the printer's name in dmDeviceName, as
 *                                  on NT; Windows 98's has the driver's (see kex_dm_name in spool_ext.c)
 *   PrintDlgExA/W                  Windows 2000's property sheet does not exist on 98: the plain dialog, asked and answered in
 *                                  PRINTDLGEX terms. KernelEx's PrintDlgExW filled a copy of the program's structure and never
 *                                  gave the answer back (Chromium's system print dialog: "Print Failed" after OK), and read a
 *                                  DEVMODEW as a DEVMODEA. A button for the current page is added to the print range. No property
 *                                  pages, callbacks or template of the program's own.
 */
#include "kexnt_common.h"
#include <ole2.h>
#include <commdlg.h>

FARPROC kex_prev_impl(const char *dll, const char *name);   /* gdiguard_ext.c */
void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);
void kex_dm_name(void *dm, const void *printer, BOOL wide);   /* spool_ext.c */

/* The printer the user chose is in DEVNAMES; write it into the DEVMODE. */
static void put_name(HGLOBAL hdm, HGLOBAL hdn, BOOL wide)
{
    void *dm; const DEVNAMES *dn;
    if (!hdm || !hdn) return;
    dm = GlobalLock(hdm); dn = (const DEVNAMES *)GlobalLock(hdn);
    if (dm && dn && dn->wDeviceOffset) kex_dm_name(dm, (const char *)dn + dn->wDeviceOffset * (wide ? 2 : 1), wide);
    if (dn) GlobalUnlock(hdn);
    if (dm) GlobalUnlock(hdm);
}

/* PRINTDLG and PAGESETUPDLG begin alike: lStructSize, hwndOwner, hDevMode, hDevNames */
static BOOL dlg(const char *name, void *p, BOOL wide)
{
    typedef BOOL (WINAPI *T)(void *);
    T f = (T)(void *)kex_prev_impl("COMDLG32.DLL", name); BOOL r;
    if (!f) { SetLastError(ERROR_CALL_NOT_IMPLEMENTED); return FALSE; }
    r = f(p);
    kex_trace(name, (DWORD)(ULONG_PTR)p, (DWORD)r, 0, 0);
    if (r) put_name(((HGLOBAL *)p)[2], ((HGLOBAL *)p)[3], wide);
    return r;
}
BOOL KEXAPI kex_PrintDlgA(LPPRINTDLGA p) { return dlg("PrintDlgA", p, FALSE); }
BOOL KEXAPI kex_PrintDlgW(LPPRINTDLGW p) { return dlg("PrintDlgW", p, TRUE); }
BOOL KEXAPI kex_PageSetupDlgA(LPPAGESETUPDLGA p) { return dlg("PageSetupDlgA", p, FALSE); }
BOOL KEXAPI kex_PageSetupDlgW(LPPAGESETUPDLGW p) { return dlg("PageSetupDlgW", p, TRUE); }

#define EX_ASK (PD_SELECTION | PD_PAGENUMS | PD_NOSELECTION | PD_NOPAGENUMS | PD_COLLATE | PD_PRINTTOFILE | PD_NOWARNING | PD_RETURNDC \
                | PD_RETURNIC | PD_RETURNDEFAULT | PD_USEDEVMODECOPIESANDCOLLATE | PD_DISABLEPRINTTOFILE | PD_HIDEPRINTTOFILE | PD_NONETWORKBUTTON)
#define EX_ANSWER (PD_SELECTION | PD_PAGENUMS | PD_COLLATE | PD_PRINTTOFILE)
static WORD page(DWORD v) { return (WORD)(v > 0xfffe ? 0xfffe : v); }

/* The fourth choice of Windows 2000's print range, which Windows 98's dialog does not have: a button behind "Selection". */
#define ID_ALL 0x420
#define ID_SEL 0x421
#define ID_PAGES 0x422
#define ID_CUR 0x4F0
#define CUR_NOT 0x00800000                                   /* PD_NOCURRENTPAGE */
typedef struct { DWORD on, set; } CURPAGE;
static UINT_PTR CALLBACK cur_hook(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    typedef HWND (WINAPI *T_DI)(HWND, int); typedef LRESULT (WINAPI *T_SM)(HWND, UINT, WPARAM, LPARAM); typedef BOOL (WINAPI *T_WR)(HWND, LPRECT); typedef int (WINAPI *T_MP)(HWND, HWND, LPPOINT, UINT); typedef LONG (WINAPI *T_PR)(HWND, LPCSTR, HANDLE);
    typedef HWND (WINAPI *T_CW)(DWORD, LPCSTR, LPCSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID); typedef HANDLE (WINAPI *T_GP)(HWND, LPCSTR); typedef BOOL (WINAPI *T_MW)(HWND, int, int, int, int, BOOL);
    static T_DI di; static T_SM sm; static T_GP gp; CURPAGE *c; HWND b;
    if (!gp) { di = (T_DI)(void *)kex_sysproc("USER32.DLL", "GetDlgItem"); sm = (T_SM)(void *)kex_sysproc("USER32.DLL", "SendMessageA"); gp = (T_GP)(void *)kex_sysproc("USER32.DLL", "GetPropA"); }
    if (m == WM_INITDIALOG) {
        T_WR wr = (T_WR)(void *)kex_sysproc("USER32.DLL", "GetWindowRect"); T_MP mp = (T_MP)(void *)kex_sysproc("USER32.DLL", "MapWindowPoints"); T_CW cw = (T_CW)(void *)kex_sysproc("USER32.DLL", "CreateWindowExA");
        T_PR pr = (T_PR)(void *)kex_sysproc("USER32.DLL", "SetPropA"); T_MW mw = (T_MW)(void *)kex_sysproc("USER32.DLL", "MoveWindow"); HWND s = di(w, ID_SEL); RECT r; int half, h;
        c = (CURPAGE *)((PRINTDLGA *)lp)->lCustData; if (!s || !c || !wr(s, &r)) return TRUE;
        mp(NULL, w, (POINT *)&r, 2); h = r.bottom - r.top; half = h * 6; if (r.right - r.left > half) mw(s, r.left, r.top, half, h, TRUE);
        b = cw(0, "BUTTON", "C&urrent page", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_RADIOBUTTON, r.left + half, r.top, h * 7, h, w, (HMENU)ID_CUR, NULL, NULL);
        if (!b) return TRUE;
        sm(b, WM_SETFONT, (WPARAM)sm(s, WM_GETFONT, 0, 0), 0); pr(w, "kexCurPage", (HANDLE)c);
        if (c->on) { sm(di(w, ID_ALL), BM_SETCHECK, 0, 0); sm(s, BM_SETCHECK, 0, 0); sm(di(w, ID_PAGES), BM_SETCHECK, 0, 0); sm(b, BM_SETCHECK, 1, 0); }
        return TRUE;
    }
    if (m == WM_COMMAND && (c = (CURPAGE *)gp(w, "kexCurPage")) != NULL && (b = di(w, ID_CUR)) != NULL) {
        int id = LOWORD(wp);
        if (id == ID_CUR) { sm(di(w, ID_ALL), BM_SETCHECK, 0, 0); sm(di(w, ID_SEL), BM_SETCHECK, 0, 0); sm(di(w, ID_PAGES), BM_SETCHECK, 0, 0); sm(b, BM_SETCHECK, 1, 0); return TRUE; }
        if (id == ID_ALL || id == ID_SEL || id == ID_PAGES || (id == 0x480 && HIWORD(wp) == EN_CHANGE) || (id == 0x481 && HIWORD(wp) == EN_CHANGE)) sm(b, BM_SETCHECK, 0, 0);
        if (id == IDOK) { c->set = (DWORD)sm(b, BM_GETCHECK, 0, 0); if (c->set) sm(di(w, ID_ALL), BM_SETCHECK, 1, 0); }     /* one of Windows' own must be chosen */
    }
    if (m == WM_DESTROY) { T_GP rp = (T_GP)(void *)kex_sysproc("USER32.DLL", "RemovePropA"); if (rp) rp(w, "kexCurPage"); }
    return FALSE;
}

/* PRINTDLG and PRINTDLGEX have the same layout for A and W: only strings that are not used here differ. */
static HRESULT dlg_ex(PRINTDLGEXW *p, BOOL wide)
{
    typedef DWORD (WINAPI *T_ERR)(void); typedef BOOL (WINAPI *T_IW)(HWND);
    T_ERR err = (T_ERR)(void *)kex_sysproc("COMDLG32.DLL", "CommDlgExtendedError"); T_IW iw = (T_IW)(void *)kex_sysproc("USER32.DLL", "IsWindow");
    PRINTDLGW d; BOOL ok; CURPAGE cur = { 0, 0 };
    if (!p) return E_INVALIDARG;
    if (IsBadWritePtr(p, sizeof *p)) return E_POINTER;
    if (p->lStructSize != sizeof *p) return E_INVALIDARG;
    if (iw && !iw(p->hwndOwner)) return E_HANDLE;
    if (!(p->Flags & (PD_NOPAGENUMS | PD_RETURNDEFAULT)) && (!p->lpPageRanges || !p->nMaxPageRanges)) return E_INVALIDARG;
    p->dwResultAction = PD_RESULT_CANCEL;
    ZeroMemory(&d, sizeof d);
    d.lStructSize = sizeof d; d.hwndOwner = p->hwndOwner; d.hDevMode = p->hDevMode; d.hDevNames = p->hDevNames;
    d.Flags = p->Flags & EX_ASK;
    d.nMinPage = page(p->nMinPage); d.nMaxPage = page(p->nMaxPage); d.nCopies = p->nCopies ? page(p->nCopies) : 1;
    d.nFromPage = d.nToPage = 0xffff;                         /* empty boxes */
    if (!(p->Flags & PD_NOPAGENUMS) && p->nPageRanges && p->lpPageRanges) { d.nFromPage = page(p->lpPageRanges[0].nFromPage); d.nToPage = page(p->lpPageRanges[0].nToPage); }
    if (!(p->Flags & (CUR_NOT | PD_RETURNDEFAULT))) {
        cur.on = p->Flags & PD_CURRENTPAGE; d.Flags |= PD_ENABLEPRINTHOOK; d.lpfnPrintHook = cur_hook; d.lCustData = (LPARAM)&cur;
    }
    ok = wide ? kex_PrintDlgW(&d) : kex_PrintDlgA((LPPRINTDLGA)&d);
    kex_trace("PrintDlgEx: flags asked / answered, result, error", p->Flags, d.Flags, (DWORD)ok, err ? err() : 0);
    p->hDevMode = d.hDevMode; p->hDevNames = d.hDevNames;      /* the dialog may have replaced them even when it was cancelled */
    if (!ok) return err && err() ? E_FAIL : S_OK;
    p->hDC = d.hDC;
    if (cur.set) d.Flags = (d.Flags & ~(PD_SELECTION | PD_PAGENUMS)) | PD_CURRENTPAGE;
    p->Flags = (p->Flags & ~(EX_ANSWER | PD_CURRENTPAGE)) | (d.Flags & (EX_ANSWER | PD_CURRENTPAGE));
    p->nCopies = d.nCopies;
    p->nPageRanges = 0;
    if ((d.Flags & PD_PAGENUMS) && p->lpPageRanges && p->nMaxPageRanges) { p->nPageRanges = 1; p->lpPageRanges[0].nFromPage = d.nFromPage; p->lpPageRanges[0].nToPage = d.nToPage; }
    p->dwResultAction = PD_RESULT_PRINT;
    return S_OK;
}
HRESULT KEXAPI kex_PrintDlgExA(LPPRINTDLGEXA p) { return dlg_ex((PRINTDLGEXW *)p, FALSE); }
HRESULT KEXAPI kex_PrintDlgExW(LPPRINTDLGEXW p) { return dlg_ex(p, TRUE); }
