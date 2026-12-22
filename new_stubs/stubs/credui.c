/* credui.dll for Windows 98 SE: CredUIPromptForCredentialsW with a dialog of our own (build NEXT). Until then the call answered "the
 * user cancelled", so a program could never ask for a name and password through it: Outlook 2010 asks so for Exchange,
 * Autodiscover and HTTP servers. Windows 98 has no store for such credentials: they go to the caller only. */
#include <windows.h>
#include <string.h>

typedef struct { DWORD cb; HWND parent; LPCWSTR message, caption; HBITMAP banner; } KUIINFO;
#define F_DO_NOT_PERSIST  0x00002
#define F_PERSIST         0x01000
#define F_SHOW_SAVE       0x00040
#define F_KEEP_USERNAME   0x100000
#define F_NO_CONFIRM_BAD  (F_DO_NOT_PERSIST | F_PERSIST)

typedef struct { char user[516], pass[260], msg[600], cap[300]; BOOL save, show, keep; int cu, cp; } KDLG;

static INT_PTR CALLBACK proc(HWND w, UINT m, WPARAM wp, LPARAM lp)
{
    KDLG *d = (KDLG *)GetWindowLongA(w, GWL_USERDATA);
    switch (m) {
    case WM_INITDIALOG: {
        RECT r, s; d = (KDLG *)lp; SetWindowLongA(w, GWL_USERDATA, (LONG)lp);
        SetWindowTextA(w, d->cap); SetDlgItemTextA(w, 10, d->msg); SetDlgItemTextA(w, 11, d->user);
        SendDlgItemMessageA(w, 11, EM_LIMITTEXT, (WPARAM)(d->cu - 1), 0); SendDlgItemMessageA(w, 12, EM_LIMITTEXT, (WPARAM)(d->cp - 1), 0);
        if (d->keep) EnableWindow(GetDlgItem(w, 11), FALSE);
        if (d->show) CheckDlgButton(w, 13, d->save ? BST_CHECKED : BST_UNCHECKED); else ShowWindow(GetDlgItem(w, 13), SW_HIDE);
        GetWindowRect(w, &r); SystemParametersInfoA(SPI_GETWORKAREA, 0, &s, 0);
        SetWindowPos(w, NULL, s.left + (s.right - s.left - r.right + r.left) / 2, s.top + (s.bottom - s.top - r.bottom + r.top) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
        SetForegroundWindow(w); SetFocus(GetDlgItem(w, d->user[0] ? 12 : 11)); return FALSE; }
    case WM_COMMAND:
        if (LOWORD(wp) == IDOK) {
            GetDlgItemTextA(w, 11, d->user, sizeof(d->user)); GetDlgItemTextA(w, 12, d->pass, sizeof(d->pass));
            if (!d->user[0]) { SetFocus(GetDlgItem(w, 11)); return TRUE; }
            if (d->show) d->save = IsDlgButtonChecked(w, 13) == BST_CHECKED;
            EndDialog(w, IDOK); return TRUE;
        }
        if (LOWORD(wp) == IDCANCEL) { EndDialog(w, IDCANCEL); return TRUE; }
    }
    return FALSE;
}

static WORD *str(WORD *p, const char *s) { do *p++ = (BYTE)*s; while (*s++); return p; }
static WORD *item(WORD *p, DWORD style, int x, int y, int cx, int cy, WORD id, WORD cls, const char *text)
{
    DLGITEMTEMPLATE *t = (DLGITEMTEMPLATE *)(((ULONG_PTR)p + 3) & ~(ULONG_PTR)3);
    t->style = style | WS_CHILD | WS_VISIBLE; t->dwExtendedStyle = 0; t->x = (short)x; t->y = (short)y; t->cx = (short)cx; t->cy = (short)cy; t->id = id;
    p = (WORD *)(t + 1); *p++ = 0xFFFF; *p++ = cls; p = str(p, text); *p++ = 0;
    return p;
}

static int run(HWND parent, KDLG *d)
{
    DWORD buf[400]; DLGTEMPLATE *t = (DLGTEMPLATE *)buf; WORD *p; HINSTANCE me = (HINSTANCE)GetModuleHandleA("CREDUI.DLL");
    memset(buf, 0, sizeof(buf));
    t->style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | DS_SETFONT; t->cdit = 9; t->cx = 220; t->cy = 118;
    p = (WORD *)(t + 1); *p++ = 0; *p++ = 0; p = str(p, ""); *p++ = 8; p = str(p, "MS Sans Serif");
    p = item(p, SS_LEFT | SS_NOPREFIX, 8, 7, 204, 32, 10, 0x82, "");
    p = item(p, SS_LEFT, 8, 46, 48, 9, 20, 0x82, "&User name:");
    p = item(p, WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL, 60, 44, 152, 12, 11, 0x81, "");
    p = item(p, SS_LEFT, 8, 63, 48, 9, 21, 0x82, "&Password:");
    p = item(p, WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD, 60, 61, 152, 12, 12, 0x81, "");
    p = item(p, BS_AUTOCHECKBOX | WS_TABSTOP, 60, 78, 152, 10, 13, 0x80, "&Remember my password");
    p = item(p, BS_DEFPUSHBUTTON | WS_TABSTOP, 106, 97, 50, 14, IDOK, 0x80, "OK");
    p = item(p, BS_PUSHBUTTON | WS_TABSTOP, 162, 97, 50, 14, IDCANCEL, 0x80, "Cancel");
    p = item(p, SS_ETCHEDHORZ, 8, 92, 204, 1, 22, 0x82, "");
    return (int)DialogBoxIndirectParamA(me, t, parent, (DLGPROC)proc, (LPARAM)d);
}

DWORD WINAPI CredUIPromptForCredentialsW(KUIINFO *info, PCWSTR target, void *reserved, DWORD err, PWSTR user, ULONG cu, PWSTR pass, ULONG cp, BOOL *save, DWORD flags);
DWORD WINAPI CredUIPromptForCredentialsW(KUIINFO *info, PCWSTR target, void *reserved, DWORD err, PWSTR user, ULONG cu, PWSTR pass, ULONG cp, BOOL *save, DWORD flags)
{
    KDLG d; char t[260]; int r; DWORD ret = ERROR_CANCELLED;
    if (!target || !*target || !user || !cu || !pass || !cp || cu > 514 || cp > 257 || reserved || (info && info->cb != sizeof(*info))) return ERROR_INVALID_PARAMETER;
    if ((flags & F_NO_CONFIRM_BAD) == F_NO_CONFIRM_BAD || ((flags & F_SHOW_SAVE) && !save)) return 1004;       /* ERROR_INVALID_FLAGS */
    memset(&d, 0, sizeof(d));
    if (!WideCharToMultiByte(CP_ACP, 0, target, -1, t, sizeof(t), NULL, NULL)) t[sizeof(t) - 1] = 0;
    if (!WideCharToMultiByte(CP_ACP, 0, user, -1, d.user, sizeof(d.user), NULL, NULL)) d.user[0] = 0;
    if (!info || !info->caption || !WideCharToMultiByte(CP_ACP, 0, info->caption, -1, d.cap, sizeof(d.cap), NULL, NULL)) { lstrcpyA(d.cap, "Connect to "); lstrcatA(d.cap, t); }
    if (!info || !info->message || !WideCharToMultiByte(CP_ACP, 0, info->message, -1, d.msg, sizeof(d.msg), NULL, NULL)) { lstrcpyA(d.msg, "Type a user name and password for "); lstrcatA(d.msg, t); }
    d.cu = (int)cu; d.cp = (int)cp; d.keep = (flags & F_KEEP_USERNAME) && d.user[0]; d.show = (flags & F_SHOW_SAVE) != 0; d.save = save && *save;
    r = run(info ? info->parent : NULL, &d);
    if (r == IDOK) {
        WCHAR u[516], p[260];
        MultiByteToWideChar(CP_ACP, 0, d.user, -1, u, 516); MultiByteToWideChar(CP_ACP, 0, d.pass, -1, p, 260);
        if ((ULONG)lstrlenW(u) < cu && (ULONG)lstrlenW(p) < cp) { memcpy(user, u, ((size_t)lstrlenW(u) + 1) * 2); memcpy(pass, p, ((size_t)lstrlenW(p) + 1) * 2); if (d.show) *save = d.save; ret = NO_ERROR; }
        else ret = ERROR_INVALID_PARAMETER;
        SecureZeroMemory(p, sizeof(p));
    }
    SecureZeroMemory(&d, sizeof(d));
    return ret;
}
