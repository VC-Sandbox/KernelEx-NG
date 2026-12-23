/*
 * prndlg_ext.c - the common print dialogs for modern programs (build NEXT).
 *
 *   PrintDlgA/W, PageSetupDlgA/W   Windows' own dialogs. The DEVMODE they return carries the printer's name in dmDeviceName, as
 *                                  on NT; Windows 98's has the driver's (see kex_dm_name in spool_ext.c)
 *   PrintDlgExA/W                  Windows 2000's property sheet does not exist on 98: the plain dialog, asked and answered in
 *                                  PRINTDLGEX terms. KernelEx's PrintDlgExW filled a copy of the program's structure and never
 *                                  gave the answer back (Chromium's system print dialog: "Print Failed" after OK), and read a
 *                                  DEVMODEW as a DEVMODEA. No property pages, callbacks or template of the program's own.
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

/* PRINTDLG and PRINTDLGEX have the same layout for A and W: only strings that are not used here differ. */
static HRESULT dlg_ex(PRINTDLGEXW *p, BOOL wide)
{
    typedef DWORD (WINAPI *T_ERR)(void); typedef BOOL (WINAPI *T_IW)(HWND);
    T_ERR err = (T_ERR)(void *)kex_sysproc("COMDLG32.DLL", "CommDlgExtendedError"); T_IW iw = (T_IW)(void *)kex_sysproc("USER32.DLL", "IsWindow");
    PRINTDLGW d; BOOL ok;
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
    ok = wide ? kex_PrintDlgW(&d) : kex_PrintDlgA((LPPRINTDLGA)&d);
    kex_trace("PrintDlgEx: flags asked / answered, result, error", p->Flags, d.Flags, (DWORD)ok, err ? err() : 0);
    p->hDevMode = d.hDevMode; p->hDevNames = d.hDevNames;      /* the dialog may have replaced them even when it was cancelled */
    if (!ok) return err && err() ? E_FAIL : S_OK;
    p->hDC = d.hDC;
    p->Flags = (p->Flags & ~(EX_ANSWER | PD_CURRENTPAGE)) | (d.Flags & EX_ANSWER);
    p->nCopies = d.nCopies;
    p->nPageRanges = 0;
    if ((d.Flags & PD_PAGENUMS) && p->lpPageRanges && p->nMaxPageRanges) { p->nPageRanges = 1; p->lpPageRanges[0].nFromPage = d.nFromPage; p->lpPageRanges[0].nToPage = d.nToPage; }
    p->dwResultAction = PD_RESULT_PRINT;
    return S_OK;
}
HRESULT KEXAPI kex_PrintDlgExA(LPPRINTDLGEXA p) { return dlg_ex((PRINTDLGEXW *)p, FALSE); }
HRESULT KEXAPI kex_PrintDlgExW(LPPRINTDLGEXW p) { return dlg_ex(p, TRUE); }
