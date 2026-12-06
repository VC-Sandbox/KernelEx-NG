/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  USER32 functions Windows 98 added, for programs on Windows 95 (see k95.h). They are computed from what
 *  Windows 95 USER32 can tell: window and client rectangles, styles, system metrics, scroll and menu queries.
 *
 *  GetMenuInfo/SetMenuInfo: 95 menus have no MENUINFO; the help id goes to 95's own Get/SetMenuContextHelpId,
 *  the other fields are remembered per menu (so a program reads back what it set). MNS_NOTIFYBYPOS works: the
 *  thread's menu commands of such menus arrive as WM_MENUCOMMAND. 95 does not draw the background brush or limit
 *  the height (that would mean drawing the menus) - see WIN95.md.
 */

#include "k95.h"
#include "kexcoresdk.h"
#include <dbt.h>
#include <string.h>

#ifndef OBJID_WINDOW
#define OBJID_WINDOW 0
#define OBJID_SYSMENU ((LONG)0xFFFFFFFF)
#define OBJID_TITLEBAR ((LONG)0xFFFFFFFE)
#define OBJID_MENU ((LONG)0xFFFFFFFD)
#define OBJID_CLIENT ((LONG)0xFFFFFFFC)
#define OBJID_VSCROLL ((LONG)0xFFFFFFFB)
#define OBJID_HSCROLL ((LONG)0xFFFFFFFA)
#endif
#ifndef STATE_SYSTEM_UNAVAILABLE
#define STATE_SYSTEM_UNAVAILABLE 0x00000001
#define STATE_SYSTEM_PRESSED 0x00000008
#define STATE_SYSTEM_INVISIBLE 0x00008000
#define STATE_SYSTEM_OFFSCREEN 0x00010000
#define STATE_SYSTEM_FOCUSABLE 0x00100000
#endif
#ifndef MN_GETHMENU
#define MN_GETHMENU 0x01E1
#endif

/********************************* windows *********************************/

extern "C" UINT WINAPI GetWindowModuleFileNameA(HWND, LPSTR, UINT);

K95API("USER32", UINT, GetWindowModuleFileNameW, 12, (HWND hwnd, LPWSTR pszFileName, UINT cchFileNameMax))
{
	char a[MAX_PATH];
	UINT n;
	if (!pszFileName || !cchFileNameMax)
		return 0;
	n = GetWindowModuleFileNameA(hwnd, a, sizeof(a));
	if (!n)
		return 0;
	n = MultiByteToWideChar(CP_ACP, 0, a, n, pszFileName, cchFileNameMax);
	if (n == cchFileNameMax)
		pszFileName[--n] = 0;
	else
		pszFileName[n] = 0;
	return n;
}

/* frame thickness of a window as Windows 95 draws it */
static void frame_size(HWND hwnd, int* cx, int* cy)
{
	LONG st = GetWindowLongA(hwnd, GWL_STYLE), ex = GetWindowLongA(hwnd, GWL_EXSTYLE);
	*cx = *cy = 0;
	if ((st & WS_THICKFRAME) && !(st & WS_MINIMIZE))
	{
		*cx = GetSystemMetrics(SM_CXFRAME);
		*cy = GetSystemMetrics(SM_CYFRAME);
	}
	else if ((st & WS_DLGFRAME) || (ex & WS_EX_DLGMODALFRAME) || (st & WS_CAPTION) == WS_CAPTION)
	{
		*cx = GetSystemMetrics(SM_CXDLGFRAME);
		*cy = GetSystemMetrics(SM_CYDLGFRAME);
	}
	else if (st & WS_BORDER)
	{
		*cx = GetSystemMetrics(SM_CXBORDER);
		*cy = GetSystemMetrics(SM_CYBORDER);
	}
}

K95API("USER32", BOOL, GetTitleBarInfo, 8, (HWND hwnd, PTITLEBARINFO pti))
{
	RECT wr;
	LONG st, ex;
	int cx, cy, cap;
	HMENU sys;
	if (!pti || pti->cbSize != sizeof(TITLEBARINFO) || !IsWindow(hwnd))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	st = GetWindowLongA(hwnd, GWL_STYLE);
	ex = GetWindowLongA(hwnd, GWL_EXSTYLE);
	GetWindowRect(hwnd, &wr);
	frame_size(hwnd, &cx, &cy);
	cap = GetSystemMetrics((ex & WS_EX_TOOLWINDOW) ? SM_CYSMCAPTION : SM_CYCAPTION);
	/* as Windows 98 reports it (measured): inside the frame, without the window icon, one caption high */
	pti->rcTitleBar.left = wr.left + cx;
	if ((st & WS_SYSMENU) && !(ex & WS_EX_TOOLWINDOW))
		pti->rcTitleBar.left += GetSystemMetrics(SM_CXSIZE);
	pti->rcTitleBar.right = wr.right - cx;
	pti->rcTitleBar.top = wr.top + cy;
	pti->rcTitleBar.bottom = pti->rcTitleBar.top + cap;
	memset(pti->rgstate, 0, sizeof(pti->rgstate));
	pti->rgstate[0] = STATE_SYSTEM_FOCUSABLE;
	pti->rgstate[1] = STATE_SYSTEM_INVISIBLE;     /* the reserved element */
	if ((st & WS_CAPTION) != WS_CAPTION)
	{
		pti->rgstate[0] |= STATE_SYSTEM_INVISIBLE;
		SetRectEmpty(&pti->rcTitleBar);
	}
	if (!(st & WS_SYSMENU) || (ex & WS_EX_TOOLWINDOW) || !(st & (WS_MINIMIZEBOX | WS_MAXIMIZEBOX)))
		pti->rgstate[2] = pti->rgstate[3] = STATE_SYSTEM_INVISIBLE;
	else
	{
		if (!(st & WS_MINIMIZEBOX))
			pti->rgstate[2] = STATE_SYSTEM_UNAVAILABLE;
		if (!(st & WS_MAXIMIZEBOX))
			pti->rgstate[3] = STATE_SYSTEM_UNAVAILABLE;
	}
	if (!(ex & WS_EX_CONTEXTHELP) || (st & (WS_MINIMIZEBOX | WS_MAXIMIZEBOX)) || !(st & WS_SYSMENU))
		pti->rgstate[4] = STATE_SYSTEM_INVISIBLE;
	if (!(st & WS_SYSMENU))
		pti->rgstate[5] = STATE_SYSTEM_INVISIBLE;
	else if ((GetClassLongA(hwnd, GCL_STYLE) & CS_NOCLOSE) ||
			((sys = GetSystemMenu(hwnd, FALSE)) && (GetMenuState(sys, SC_CLOSE, MF_BYCOMMAND) & (MF_GRAYED | MF_DISABLED))))
		pti->rgstate[5] = STATE_SYSTEM_UNAVAILABLE;
	return TRUE;
}

/******************************** scroll bars ********************************/

K95API("USER32", BOOL, GetScrollBarInfo, 12, (HWND hwnd, LONG idObject, PSCROLLBARINFO psbi))
{
	SCROLLINFO si;
	RECT cr, r;
	POINT o = { 0, 0 };
	LONG st;
	int bar, len, arrow, pixels, thumb, pos, range;
	BOOL vert;
	if (!psbi || psbi->cbSize != sizeof(SCROLLBARINFO) || !IsWindow(hwnd))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	st = GetWindowLongA(hwnd, GWL_STYLE);
	memset((BYTE*) psbi + sizeof(DWORD), 0, sizeof(SCROLLBARINFO) - sizeof(DWORD));
	if (idObject == OBJID_CLIENT)
	{
		char cls[16];
		if (!GetClassNameA(hwnd, cls, sizeof(cls)) || lstrcmpiA(cls, "ScrollBar"))
		{
			SetLastError(ERROR_INVALID_PARAMETER);   /* not a scroll bar control */
			return FALSE;
		}
		bar = SB_CTL;
		vert = (st & SBS_VERT) != 0;
		GetWindowRect(hwnd, &r);
	}
	else if (idObject == OBJID_VSCROLL || idObject == OBJID_HSCROLL)
	{
		vert = idObject == OBJID_VSCROLL;
		bar = vert ? SB_VERT : SB_HORZ;
		GetClientRect(hwnd, &cr);
		ClientToScreen(hwnd, &o);
		OffsetRect(&cr, o.x, o.y);
		/* Windows 95 puts window scroll bars right next to the client area, inside the client edge */
		if (vert)
			SetRect(&r, cr.right, cr.top, cr.right + GetSystemMetrics(SM_CXVSCROLL), cr.bottom);
		else
			SetRect(&r, cr.left, cr.bottom, cr.right, cr.bottom + GetSystemMetrics(SM_CYHSCROLL));
		if (GetWindowLongA(hwnd, GWL_EXSTYLE) & WS_EX_LEFTSCROLLBAR && vert)
			OffsetRect(&r, -(cr.right - cr.left) - (r.right - r.left), 0);
		if (!(st & (vert ? WS_VSCROLL : WS_HSCROLL)))
		{
			psbi->rcScrollBar = r;
			psbi->rgstate[0] = STATE_SYSTEM_INVISIBLE;
			return TRUE;
		}
	}
	else
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	psbi->rcScrollBar = r;
	si.cbSize = sizeof(si);
	si.fMask = SIF_ALL;
	if (!GetScrollInfo(hwnd, bar, &si))
		si.nMin = si.nMax = si.nPage = si.nPos = 0;
	len = vert ? r.bottom - r.top : r.right - r.left;
	arrow = GetSystemMetrics(vert ? SM_CYVSCROLL : SM_CXHSCROLL);
	if (2 * arrow > len)
		arrow = len / 2;
	psbi->dxyLineButton = arrow;
	pixels = len - 2 * arrow;
	range = si.nMax - si.nMin + 1;
	if (si.nPage)
		thumb = range > 0 ? MulDiv(pixels, si.nPage, range) : pixels;
	else
		thumb = GetSystemMetrics(vert ? SM_CYVTHUMB : SM_CXHTHUMB);
	if (thumb < 6)                        /* the shortest thumb 95 draws */
		thumb = 6;
	if (pixels < thumb || range <= 1 || (int) si.nPage >= range)
	{
		psbi->xyThumbTop = psbi->xyThumbBottom = 0;
		psbi->rgstate[2] = STATE_SYSTEM_INVISIBLE;     /* no thumb */
	}
	else
	{
		int span = range - (si.nPage ? (int) si.nPage : 1);
		pos = arrow + (span > 0 ? MulDiv(pixels - thumb, si.nPos - si.nMin, span) : 0);
		psbi->xyThumbTop = pos;
		psbi->xyThumbBottom = pos + thumb;
	}
	if (!IsWindowEnabled(hwnd))
		psbi->rgstate[0] |= STATE_SYSTEM_UNAVAILABLE;
	if (!IsWindowVisible(hwnd))
		psbi->rgstate[0] |= STATE_SYSTEM_INVISIBLE;
	return TRUE;
}

/******************************** combo / list boxes ********************************/

/* The list of a CBS_DROPDOWN / CBS_DROPDOWNLIST combo box: on Windows 95 a "ComboLBox" window that is a child of
 * the desktop, with no parent, owner or window-word link back to the combo box (measured). It belongs to the
 * combo box's thread, has the combo box's item count and the width of its dropped-down rectangle, and USER
 * creates it right after the combo box (the next window handle). A CBS_SIMPLE list is the combo box's child. */
static HWND find_combo_list(HWND combo)
{
	HWND w = NULL, best = NULL;
	DWORD tid = GetWindowThreadProcessId(combo, NULL), bestd = 0xffffffff;
	LRESULT count = SendMessageA(combo, CB_GETCOUNT, 0, 0);
	RECT dr;
	int width = -1;
	char cls[16];
	for (w = GetWindow(combo, GW_CHILD) ; w ; w = GetWindow(w, GW_HWNDNEXT))
		if (GetClassNameA(w, cls, sizeof(cls)) && !lstrcmpiA(cls, "ComboLBox"))
			return w;
	if (SendMessageA(combo, CB_GETDROPPEDCONTROLRECT, 0, (LPARAM) &dr))
		width = dr.right - dr.left;
	w = NULL;
	while ((w = FindWindowExA(NULL, w, "ComboLBox", NULL)) != NULL)
	{
		RECT r;
		DWORD d;
		if (GetWindowThreadProcessId(w, NULL) != tid || SendMessageA(w, LB_GETCOUNT, 0, 0) != count)
			continue;
		GetWindowRect(w, &r);
		if (width >= 0 && r.right - r.left != width)
			continue;
		d = (DWORD) (ULONG_PTR) w - (DWORD) (ULONG_PTR) combo;   /* created after the combo box: small positive */
		if (d < bestd)
		{
			bestd = d;
			best = w;
		}
	}
	return best;
}

K95API("USER32", BOOL, GetComboBoxInfo, 8, (HWND hwndCombo, PCOMBOBOXINFO pcbi))
{
	char cls[16];
	LONG st;
	RECT cr;
	if (!pcbi || pcbi->cbSize != sizeof(COMBOBOXINFO) || !IsWindow(hwndCombo) ||
			!GetClassNameA(hwndCombo, cls, sizeof(cls)) || lstrcmpiA(cls, "ComboBox"))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	st = GetWindowLongA(hwndCombo, GWL_STYLE);
	GetClientRect(hwndCombo, &cr);
	pcbi->hwndCombo = hwndCombo;
	pcbi->hwndItem = NULL;
	pcbi->hwndList = NULL;
	pcbi->stateButton = 0;
	pcbi->rcButton = cr;
	if ((st & 3) == CBS_SIMPLE)
	{
		SetRectEmpty(&pcbi->rcButton);
		pcbi->stateButton = STATE_SYSTEM_INVISIBLE;
	}
	else
	{
		/* the button sits inside the combo box's own 3D edge (Windows 98: (132,2)-(148,22) in a 150x24 client) */
		int ex = GetSystemMetrics(SM_CXEDGE), ey = GetSystemMetrics(SM_CYEDGE);
		SetRect(&pcbi->rcButton, cr.right - ex - GetSystemMetrics(SM_CXVSCROLL), cr.top + ey, cr.right - ex, cr.bottom - ey);
		if (SendMessageA(hwndCombo, CB_GETDROPPEDSTATE, 0, 0))
			pcbi->stateButton = STATE_SYSTEM_PRESSED;
	}
	/* the edit control of CBS_SIMPLE / CBS_DROPDOWN is a child; its rectangle is the item rectangle */
	{
		HWND c;
		for (c = GetWindow(hwndCombo, GW_CHILD) ; c ; c = GetWindow(c, GW_HWNDNEXT))
			if (GetClassNameA(c, cls, sizeof(cls)) && !lstrcmpiA(cls, "Edit"))
				pcbi->hwndItem = c;
	}
	if (pcbi->hwndItem)
	{
		RECT er;
		GetWindowRect(pcbi->hwndItem, &er);
		MapWindowPoints(NULL, hwndCombo, (POINT*) &er, 2);
		pcbi->rcItem = er;
	}
	else
	{
		pcbi->rcItem = cr;
		if ((st & 3) != CBS_SIMPLE)
			pcbi->rcItem.right = cr.right - GetSystemMetrics(SM_CXVSCROLL);
		InflateRect(&pcbi->rcItem, -3, -3);
		pcbi->hwndItem = NULL;         /* CBS_DROPDOWNLIST: no item window (Windows 98 returns NULL) */
	}
	pcbi->hwndList = find_combo_list(hwndCombo);
	return TRUE;
}

K95API("USER32", DWORD, GetListBoxInfo, 4, (HWND hwnd))
{
	RECT cr;
	LRESULT h;
	if (!IsWindow(hwnd))
		return 0;
	/* items per column: a single-column list box has them all in one column (Windows 98: 20 for 20 items) */
	if (!(GetWindowLongA(hwnd, GWL_STYLE) & LBS_MULTICOLUMN))
	{
		h = SendMessageA(hwnd, LB_GETCOUNT, 0, 0);
		return h == LB_ERR ? 0 : (DWORD) h;
	}
	GetClientRect(hwnd, &cr);
	h = SendMessageA(hwnd, LB_GETITEMHEIGHT, 0, 0);
	if (h <= 0 || h == LB_ERR)
		return 0;
	return (DWORD) ((cr.bottom - cr.top) / h);    /* items that fit in one column */
}

/********************************* menus *********************************/

K95API("USER32", BOOL, EndMenu, 0, (void))
{
	/* the thread's menu loop holds the capture on its owner window; WM_CANCELMODE ends it there */
	HWND cap = GetCapture();
	if (cap && GetWindowThreadProcessId(cap, NULL) == GetCurrentThreadId())
		SendMessageA(cap, WM_CANCELMODE, 0, 0);
	return TRUE;
}

#define MAX_MENUS 256
static struct menuinfo_slot { HMENU h; DWORD style; UINT cyMax; HBRUSH hbrBack; ULONG_PTR data; } menus[MAX_MENUS];
static LONG menus_lock;

static void mlock(void)   { while (InterlockedExchange(&menus_lock, 1)) Sleep(1); }
static void munlock(void) { InterlockedExchange(&menus_lock, 0); }

static struct menuinfo_slot* menu_slot(HMENU h, BOOL create)
{
	int i, freei = -1;
	for (i = 0 ; i < MAX_MENUS ; i++)
	{
		if (menus[i].h == h)
			return &menus[i];
		if (freei < 0 && (!menus[i].h || !IsMenu(menus[i].h)))
			freei = i;
	}
	if (!create || freei < 0)
		return NULL;
	memset(&menus[freei], 0, sizeof(menus[freei]));
	menus[freei].h = h;
	return &menus[freei];
}

static BOOL set_menu_info(HMENU h, LPCMENUINFO mi, int depth)
{
	struct menuinfo_slot* s;
	if (mi->fMask & MIM_HELPID)
		SetMenuContextHelpId(h, mi->dwContextHelpID);
	if (mi->fMask & (MIM_STYLE | MIM_MAXHEIGHT | MIM_BACKGROUND | MIM_MENUDATA))
	{
		mlock();
		s = menu_slot(h, TRUE);
		if (s)
		{
			if (mi->fMask & MIM_STYLE)
				s->style = mi->dwStyle;
			if (mi->fMask & MIM_MAXHEIGHT)
				s->cyMax = mi->cyMax;
			if (mi->fMask & MIM_BACKGROUND)
				s->hbrBack = mi->hbrBack;
			if (mi->fMask & MIM_MENUDATA)
				s->data = mi->dwMenuData;
		}
		munlock();
		if (!s)
		{
			SetLastError(ERROR_NOT_ENOUGH_MEMORY);
			return FALSE;
		}
	}
	if ((mi->fMask & MIM_APPLYTOSUBMENUS) && depth < 16)
	{
		int i, n = GetMenuItemCount(h);
		for (i = 0 ; i < n ; i++)
		{
			HMENU sub = GetSubMenu(h, i);
			if (sub)
				set_menu_info(sub, mi, depth + 1);
		}
	}
	return TRUE;
}

/* MNS_NOTIFYBYPOS: a menu choice comes as WM_MENUCOMMAND (wParam = item position, lParam = menu) instead of
 * WM_COMMAND. Windows 95's menu loop posts WM_COMMAND with the item id only, so for a thread that set the style two
 * thread hooks do it: the last item highlighted (WM_MENUSELECT, sent during the menu loop) gives menu and
 * position, and the menu's WM_COMMAND for that id is rewritten as it is taken from the queue. */
#ifndef MNS_NOTIFYBYPOS
#define MNS_NOTIFYBYPOS 0x08000000
#endif
#ifndef WM_MENUCOMMAND
#define WM_MENUCOMMAND 0x0126
#endif

static int nbp_find(k95_proc* p, DWORD tid)
{
	int i;
	for (i = 0 ; i < 8 ; i++)
		if (p->nbp[i].tid == tid)
			return i;
	return -1;
}

static BOOL menu_notifies_by_pos(HMENU m)
{
	struct menuinfo_slot* s;
	BOOL r;
	mlock();
	s = menu_slot(m, FALSE);
	r = s && (s->style & MNS_NOTIFYBYPOS);
	munlock();
	return r;
}

static LRESULT CALLBACK nbp_call(int code, WPARAM wp, LPARAM lp)
{
	k95_proc* p = k95_get_proc();
	int i = p ? nbp_find(p, GetCurrentThreadId()) : -1;
	if (code == HC_ACTION && i >= 0)
	{
		CWPSTRUCT* c = (CWPSTRUCT*) lp;
		if (c->message == WM_MENUSELECT && c->lParam && HIWORD(c->wParam) != 0xFFFF && !(HIWORD(c->wParam) & MF_POPUP))
		{
			p->nbp[i].menu = (HMENU) c->lParam;
			p->nbp[i].id = LOWORD(c->wParam);
		}
	}
	return CallNextHookEx(i >= 0 ? p->nbp[i].call : NULL, code, wp, lp);
}

static LRESULT CALLBACK nbp_get(int code, WPARAM wp, LPARAM lp)
{
	k95_proc* p = k95_get_proc();
	int i = p ? nbp_find(p, GetCurrentThreadId()) : -1;
	if (code == HC_ACTION && i >= 0)
	{
		MSG* m = (MSG*) lp;
		/* a menu's command: HIWORD(wParam) 0 and no control window */
		if (m->message == WM_COMMAND && HIWORD(m->wParam) == 0 && !m->lParam && p->nbp[i].menu &&
				LOWORD(m->wParam) == p->nbp[i].id && IsMenu(p->nbp[i].menu) && menu_notifies_by_pos(p->nbp[i].menu))
		{
			int n = GetMenuItemCount(p->nbp[i].menu), k;
			for (k = 0 ; k < n ; k++)
				if (GetMenuItemID(p->nbp[i].menu, k) == p->nbp[i].id)
				{
					/* Windows 98/ME layout (measured, and in Microsoft's documentation): position in the high
					 * word, item id in the low word; lParam the menu (98 itself passes an unusable value there) */
					m->message = WM_MENUCOMMAND;
					m->wParam = MAKELONG(p->nbp[i].id, k);
					m->lParam = (LPARAM) p->nbp[i].menu;
					break;
				}
			if (wp == PM_REMOVE)
				p->nbp[i].menu = NULL;
		}
	}
	return CallNextHookEx(i >= 0 ? p->nbp[i].get : NULL, code, wp, lp);
}

/* the hooks for the calling thread, once */
static void nbp_install(void)
{
	k95_proc* p = k95_get_proc();
	DWORD tid = GetCurrentThreadId();
	int i;
	if (!p)
		return;
	EnterCriticalSection(&p->cs);
	if (nbp_find(p, tid) < 0 && (i = nbp_find(p, 0)) >= 0)
	{
		p->nbp[i].tid = tid;
		p->nbp[i].menu = NULL;
		p->nbp[i].call = SetWindowsHookExA(WH_CALLWNDPROC, nbp_call, NULL, tid);
		p->nbp[i].get = SetWindowsHookExA(WH_GETMESSAGE, nbp_get, NULL, tid);
	}
	LeaveCriticalSection(&p->cs);
}

/* a thread's hooks end with the thread (kexbases' thread detach would be better; the slot is reused when the
 * thread id is free again - checked here) */
static void nbp_cleanup(void)
{
	k95_proc* p = k95_get_proc();
	int i;
	if (!p)
		return;
	EnterCriticalSection(&p->cs);
	for (i = 0 ; i < 8 ; i++)
		if (p->nbp[i].tid && p->nbp[i].tid != GetCurrentThreadId())
		{
			HANDLE t = kexOpenThread(SYNCHRONIZE, FALSE, p->nbp[i].tid);   /* KernelEx core: 95 has no OpenThread */
			if (t)
				CloseHandle(t);
			else
				memset(&p->nbp[i], 0, sizeof(p->nbp[i]));      /* that thread is gone (and its hooks with it) */
		}
	LeaveCriticalSection(&p->cs);
}

K95API("USER32", BOOL, SetMenuInfo, 8, (HMENU hmenu, LPCMENUINFO lpcmi))
{
	BOOL r;
	if (!lpcmi || lpcmi->cbSize != sizeof(MENUINFO) || !IsMenu(hmenu))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	r = set_menu_info(hmenu, lpcmi, 0);
	if (r && (lpcmi->fMask & MIM_STYLE) && (lpcmi->dwStyle & MNS_NOTIFYBYPOS))
	{
		nbp_cleanup();
		nbp_install();
	}
	return r;
}

K95API("USER32", BOOL, GetMenuInfo, 8, (HMENU hmenu, LPMENUINFO lpmi))
{
	struct menuinfo_slot* s;
	if (!lpmi || lpmi->cbSize != sizeof(MENUINFO) || !IsMenu(hmenu))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	mlock();
	s = menu_slot(hmenu, FALSE);
	if (lpmi->fMask & MIM_STYLE)
		lpmi->dwStyle = s ? s->style : 0;
	if (lpmi->fMask & MIM_MAXHEIGHT)
		lpmi->cyMax = s ? s->cyMax : 0;
	if (lpmi->fMask & MIM_BACKGROUND)
		lpmi->hbrBack = s ? s->hbrBack : NULL;
	if (lpmi->fMask & MIM_MENUDATA)
		lpmi->dwMenuData = s ? s->data : 0;
	munlock();
	if (lpmi->fMask & MIM_HELPID)
		lpmi->dwContextHelpID = GetMenuContextHelpId(hmenu);
	return TRUE;
}

K95API("USER32", BOOL, GetMenuBarInfo, 16, (HWND hwnd, LONG idObject, LONG idItem, PMENUBARINFO pmbi))
{
	HMENU menu;
	RECT r;
	int i, n;
	if (!pmbi || pmbi->cbSize != sizeof(MENUBARINFO) || !IsWindow(hwnd) || idItem < 0)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	memset((BYTE*) pmbi + sizeof(DWORD), 0, sizeof(MENUBARINFO) - sizeof(DWORD));
	if (idObject == OBJID_MENU)
	{
		LONG st = GetWindowLongA(hwnd, GWL_STYLE);
		menu = (st & WS_CHILD) ? NULL : GetMenu(hwnd);
		if (!menu || !IsMenu(menu))
		{
			SetLastError(ERROR_INVALID_MENU_HANDLE);
			return FALSE;
		}
		n = GetMenuItemCount(menu);
		if (idItem > n)
		{
			SetLastError(ERROR_INVALID_PARAMETER);
			return FALSE;
		}
		if (idItem)
			GetMenuItemRect(hwnd, menu, idItem - 1, &pmbi->rcBar);
		else
		{
			/* the whole bar: across the window inside the frame, from the first item row to the last */
			RECT wr;
			int cx, cy;
			SetRectEmpty(&r);
			for (i = 0 ; i < n ; i++)
			{
				RECT ir;
				if (GetMenuItemRect(hwnd, menu, i, &ir))
					UnionRect(&r, &r, &ir);
			}
			GetWindowRect(hwnd, &wr);
			frame_size(hwnd, &cx, &cy);
			r.left = wr.left + cx;
			r.right = wr.right - cx;
			pmbi->rcBar = r;
		}
	}
	else if (idObject == OBJID_SYSMENU)
	{
		RECT wr;
		int cx, cy;
		menu = GetSystemMenu(hwnd, FALSE);
		if (!menu)
		{
			SetLastError(ERROR_INVALID_MENU_HANDLE);
			return FALSE;
		}
		/* the window icon at the top left inside the frame, one caption button in size (Windows 98: (4,4)-(22,22)) */
		GetWindowRect(hwnd, &wr);
		frame_size(hwnd, &cx, &cy);
		SetRect(&pmbi->rcBar, wr.left + cx, wr.top + cy, wr.left + cx + GetSystemMetrics(SM_CXSIZE),
				wr.top + cy + GetSystemMetrics(SM_CYSIZE));
	}
	else if (idObject == OBJID_CLIENT)
	{
		/* hwnd is a popup menu window (#32768) */
		menu = (HMENU) SendMessageA(hwnd, MN_GETHMENU, 0, 0);
		if (!menu)
		{
			SetLastError(ERROR_INVALID_MENU_HANDLE);
			return FALSE;
		}
		if (idItem)
			GetMenuItemRect(NULL, menu, idItem - 1, &pmbi->rcBar);
		else
			GetWindowRect(hwnd, &pmbi->rcBar);
		pmbi->hwndMenu = hwnd;
	}
	else
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	pmbi->hMenu = menu;
	return TRUE;
}

/******************************** clipboard ********************************/

/* the change count KernelEx's clipboard viewer in MPREXE keeps (core/main.cpp); 0 if it is not running */
K95API("USER32", DWORD, GetClipboardSequenceNumber, 0, (void))
{
	return kexK95ClipboardSequence();
}

/******************************** BlockInput ********************************/

/* Windows 95 has no BlockInput. While a journal playback hook is installed, Windows ignores the keyboard and the
 * mouse (documented journal behaviour); Ctrl+Esc and Ctrl+Alt+Del cancel the hook (WM_CANCELJOURNAL), and it goes
 * away with the process - so input can never stay locked. A thread of the calling process holds the hook; it
 * plays back only a mouse move to where the cursor already is, once a second, and ends when BlockInput(FALSE)
 * is called or the thread that blocked input ends (as on Windows 98/NT). */
static LRESULT CALLBACK block_proc(int code, WPARAM wp, LPARAM lp)
{
	k95_proc* p = k95_get_proc();          /* the hook runs in this process's hook thread */
	if (!p)
		return 0;
	if (code == HC_GETNEXT)
	{
		EVENTMSG* e = (EVENTMSG*) lp;
		POINT pt;
		DWORD now = GetTickCount();
		GetCursorPos(&pt);
		e->message = WM_MOUSEMOVE;
		e->paramL = pt.x;
		e->paramH = pt.y;
		e->time = now;
		e->hwnd = NULL;
		if (!p->block_next)
			p->block_next = now + 1000;
		return (LONG) (p->block_next - now) > 0 ? (LRESULT) (p->block_next - now) : 0;
	}
	if (code == HC_SKIP)
		p->block_next = 0;
	return 0;
}

static DWORD WINAPI block_thread_proc(LPVOID param)
{
	HANDLE caller = (HANDLE) param;
	HHOOK hook;
	MSG m;
	HMODULE self;
	m.message = 0;
	self = GetModuleHandleA("KEXBASES.DLL");
	PeekMessageA(&m, NULL, 0, 0, PM_NOREMOVE);         /* a message queue for the quit message */
	hook = SetWindowsHookExA(WH_JOURNALPLAYBACK, block_proc, self, 0);
	if (hook)
	{
		for (;;)
		{
			DWORD r = MsgWaitForMultipleObjects(caller ? 1 : 0, &caller, FALSE, INFINITE, QS_ALLINPUT);
			if (caller && r == WAIT_OBJECT_0)
				break;                                     /* the thread that blocked input ended */
			while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE))
			{
				if (m.message == WM_QUIT || m.message == WM_CANCELJOURNAL)
					goto done;
				DispatchMessageA(&m);
			}
		}
done:
		if (m.message != WM_CANCELJOURNAL)
			UnhookWindowsHookEx(hook);
	}
	if (caller)
		CloseHandle(caller);
	return 0;
}

K95API("USER32", BOOL, BlockInput, 4, (BOOL fBlockIt))
{
	k95_proc* p = k95_get_proc();
	DWORD code = STILL_ACTIVE;
	if (!p)
		return FALSE;
	EnterCriticalSection(&p->cs);
	/* a hook thread that ended (journal cancelled, caller gone) no longer blocks */
	if (p->block_thread && GetExitCodeThread(p->block_thread, &code) && code != STILL_ACTIVE)
	{
		CloseHandle(p->block_thread);
		p->block_thread = NULL;
	}
	if (fBlockIt)
	{
		HANDLE caller = NULL;
		if (p->block_thread)
		{
			LeaveCriticalSection(&p->cs);
			return p->block_caller == GetCurrentThreadId();   /* already blocked */
		}
		DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &caller, SYNCHRONIZE, FALSE, 0);
		p->block_thread = CreateThread(NULL, 0, block_thread_proc, caller, 0, &p->block_tid);
		p->block_caller = GetCurrentThreadId();
		if (!p->block_thread && caller)
			CloseHandle(caller);
	}
	else if (p->block_thread)
	{
		PostThreadMessageA(p->block_tid, WM_QUIT, 0, 0);
		WaitForSingleObject(p->block_thread, 5000);
		CloseHandle(p->block_thread);
		p->block_thread = NULL;
	}
	LeaveCriticalSection(&p->cs);
	return fBlockIt ? p->block_thread != NULL : TRUE;
}

/******************************** devices ********************************/

/* Windows 95 sends WM_DEVICECHANGE for volumes and ports to all top-level windows without registration; device
 * interface notifications (DBT_DEVTYP_DEVICEINTERFACE / DBT_DEVTYP_HANDLE) do not exist there. Registration
 * succeeds so programs start; the broadcast notifications arrive as before. */
typedef struct { DWORD magic; HANDLE recipient; } devnotify;

K95API("USER32", HANDLE, RegisterDeviceNotificationA, 12, (HANDLE hRecipient, LPVOID NotificationFilter, DWORD Flags))
{
	DEV_BROADCAST_HDR* h = (DEV_BROADCAST_HDR*) NotificationFilter;
	devnotify* d;
	if (!hRecipient || !h || h->dbch_size < sizeof(DEV_BROADCAST_HDR) || (Flags & ~5))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return NULL;
	}
	if (!(Flags & 1) && !IsWindow((HWND) hRecipient))    /* DEVICE_NOTIFY_WINDOW_HANDLE = 0 */
	{
		SetLastError(ERROR_INVALID_WINDOW_HANDLE);
		return NULL;
	}
	d = (devnotify*) HeapAlloc(GetProcessHeap(), 0, sizeof(devnotify));
	if (!d)
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return NULL;
	}
	d->magic = 0x4B393544;   /* "D59K" */
	d->recipient = hRecipient;
	return (HANDLE) d;
}

K95API("USER32", BOOL, UnregisterDeviceNotification, 4, (HANDLE Handle))
{
	devnotify* d = (devnotify*) Handle;
	if (!d || IsBadReadPtr(d, sizeof(*d)) || d->magic != 0x4B393544)
	{
		SetLastError(ERROR_INVALID_HANDLE);
		return FALSE;
	}
	d->magic = 0;
	HeapFree(GetProcessHeap(), 0, d);
	return TRUE;
}
