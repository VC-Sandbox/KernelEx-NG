/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  OLEACC.DLL for Windows 95 (Microsoft Active Accessibility; Windows 98 has it, Windows 95 only got it from a
 *  separate redistributable), written from the documented MSAA interface and from what Windows 98 SE's OLEACC
 *  (4.02.2209) was measured to do (verify/k98acc.c):
 *   - role and state texts, GetOleaccVersionInfo;
 *   - the standard objects of a window (OBJID_WINDOW: role window, 7 children = its frame parts), of its client
 *     area (OBJID_CLIENT: the child windows as children, or the control's own role, value, default action and
 *     states for buttons, edits, statics, list boxes, combo boxes and scroll bars) and of its frame parts
 *     (title bar, system menu, menu bar, scroll bars, size grip); a control without a caption of its own (edit,
 *     list, combo, scroll bar) is named after the label (static or group box) before it, and "&x" in the name's
 *     text gives the keyboard shortcut "Alt+x";
 *   - LresultFromObject / ObjectFromLresult carry an interface through COM marshaling (a global atom names the
 *     shared memory with the marshal data); IAccessible's type library (oleacc.idl, a TYPELIB resource) is
 *     registered on first use so that the universal marshaler can carry it between processes;
 *   - AccessibleObjectFromWindow asks the window (WM_GETOBJECT) before giving the standard object.
 *  The items inside lists, combo boxes and scroll bars are counted but are plain children (no objects of their
 *  own), and the frame parts have no children of their own (the counts are 98's); there are no window events
 *  in Windows 95, so AccessibleObjectFromEvent only works for the objects above.
 */
#define COBJMACROS
#include "../aux95.h"
#include <ole2.h>
#include <oleacc.h>
#include <string.h>

X95DATA const GUID x95_IID_IAccessible = { 0x618736e0, 0x3c3d, 0x11cf, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
X95DATA const GUID x95_IID_IAccessibleHandler = { 0x03022430, 0xabc4, 0x11d0, { 0xbd, 0xe2, 0x00, 0xaa, 0x00, 0x1a, 0x19, 0x53 } };
X95DATA const GUID x95_LIBID_Accessibility = { 0x1ea4dbf0, 0x3c3b, 0x11cf, { 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

static const GUID k_IID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID k_IID_IDispatch = { 0x00020400, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID k_IID_IOleWindow = { 0x00000114, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };
#define IID_ACC (&x95_IID_IAccessible)

static HINSTANCE self;

/******************************** texts ********************************/

static const char* const roles[] = { "unknown object", "title bar", "menu bar", "scroll bar", "grip", "sound", "cursor",
	"caret", "alert", "window", "client", "popup menu", "menu item", "tool tip", "application", "document", "pane",
	"chart", "dialog", "border", "grouping", "separator", "tool bar", "status bar", "table", "column header",
	"row header", "column", "row", "cell", "link", "help balloon", "character", "list", "list item", "outline",
	"outline item", "page tab", "property page", "indicator", "graphic", "text", "editable text", "push button",
	"check box", "radio button", "combo box", "drop down", "progress bar", "dial", "hot key field", "slider",
	"spin box", "diagram", "animation", "equation", "drop down button", "menu button", "grid drop down button",
	"white space", "page tab list", "clock" };
static const char* const states[] = { "unavailable", "selected", "focused", "pressed", "checked", "mixed", "read only",
	"hot tracked", "default", "expanded", "collapsed", "busy", "floating", "marqueed", "animated", "invisible",
	"offscreen", "sizeable", "moveable", "self voicing", "focusable", "selectable", "linked", "traversed",
	"multiple selectable", "extended selectable", "alert low", "alert medium", "alert high", "protected" };

static UINT text_a(const char* s, LPSTR buf, UINT cch)
{
	UINT n = s ? strlen(s) : 0;
	if (!buf)
		return n;
	if (!cch)
		return 0;
	if (n > cch - 1)
		n = cch - 1;
	memcpy(buf, s, n);
	buf[n] = 0;
	return n;
}

static UINT text_w(const char* s, LPWSTR buf, UINT cch)
{
	UINT n = s ? strlen(s) : 0, i;
	if (!buf)
		return n;
	if (!cch)
		return 0;
	if (n > cch - 1)
		n = cch - 1;
	for (i = 0 ; i < n ; i++)
		buf[i] = (unsigned char) s[i];
	buf[n] = 0;
	return n;
}

static const char* role_text(DWORD role)
{
	return role < sizeof(roles) / sizeof(roles[0]) ? roles[role] : NULL;
}

/* one state's text: 0 is "normal"; with several bits, the highest one (as 98 gives "selected" for 3) */
static const char* state_text(DWORD state)
{
	int i;
	if (!state)
		return "normal";
	for (i = 31 ; i >= 0 && !(state & (1u << i)) ; i--)
		;
	return i < 30 ? states[i] : NULL;
}

X95 UINT WINAPI x95_GetRoleTextA(DWORD role, LPSTR buf, UINT cch) { return text_a(role_text(role), buf, cch); }
X95 UINT WINAPI x95_GetRoleTextW(DWORD role, LPWSTR buf, UINT cch) { return text_w(role_text(role), buf, cch); }
X95 UINT WINAPI x95_GetStateTextA(DWORD state, LPSTR buf, UINT cch) { return text_a(state_text(state), buf, cch); }
X95 UINT WINAPI x95_GetStateTextW(DWORD state, LPWSTR buf, UINT cch) { return text_w(state_text(state), buf, cch); }

X95 VOID WINAPI x95_GetOleaccVersionInfo(DWORD* ver, DWORD* build)
{
	/* Windows 98 SE's: 4.2, build 2209 */
	if (ver)
		*ver = 0x00040002;
	if (build)
		*build = 0x08a10000;
}

static BSTR bstr(const char* s)
{
	int n = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0);
	BSTR b = SysAllocStringLen(NULL, n ? n - 1 : 0);
	if (b && n)
		MultiByteToWideChar(CP_ACP, 0, s, -1, b, n);
	return b;
}

/******************************** windows ********************************/

enum { K_GENERIC, K_BUTTON, K_EDIT, K_STATIC, K_LIST, K_COMBO, K_SCROLL };

static int kind_of_class(const char* cls)
{
	if (!lstrcmpiA(cls, "Button")) return K_BUTTON;
	if (!lstrcmpiA(cls, "Edit")) return K_EDIT;
	if (!lstrcmpiA(cls, "Static")) return K_STATIC;
	if (!lstrcmpiA(cls, "ListBox")) return K_LIST;
	if (!lstrcmpiA(cls, "ComboBox")) return K_COMBO;
	if (!lstrcmpiA(cls, "ScrollBar")) return K_SCROLL;
	return K_GENERIC;
}

static int kind_of(HWND h)
{
	char cls[64];
	if (!GetClassNameA(h, cls, sizeof(cls)))
		return K_GENERIC;
	return kind_of_class(cls);
}

/* "&Push me" -> "Push me", mnemonic 'p' */
static void strip_amp(const char* in, char* out, char* mn)
{
	*mn = 0;
	for ( ; *in ; in++)
	{
		if (*in == '&')
		{
			if (in[1] == '&')
				in++;
			else if (in[1])
			{
				if (!*mn)
					*mn = (char) (DWORD) CharLowerA((LPSTR) (DWORD) (unsigned char) in[1]);
				continue;
			}
		}
		*out++ = *in;
	}
	*out = 0;
}

static int is_label(HWND h)
{
	char cls[64];
	if (!h || !GetClassNameA(h, cls, sizeof(cls)))
		return 0;
	if (!lstrcmpiA(cls, "Static"))
	{
		DWORD t = GetWindowLongA(h, GWL_STYLE) & 0x1f;
		return t != SS_ICON && t != SS_BITMAP && t != SS_ENHMETAFILE && t != SS_BLACKRECT && t != SS_GRAYRECT
				&& t != SS_WHITERECT && t != SS_BLACKFRAME && t != SS_GRAYFRAME && t != SS_WHITEFRAME;
	}
	if (!lstrcmpiA(cls, "Button"))
		return (GetWindowLongA(h, GWL_STYLE) & 0x0f) == BS_GROUPBOX;
	return 0;
}

/* a window's name and shortcut: its text, or for controls whose text is their value the label before them */
static int window_name(HWND h, char* name, char* mn)
{
	char raw[512];
	int k = kind_of(h);
	HWND src = h;
	*name = 0;
	*mn = 0;
	if (k == K_EDIT || k == K_LIST || k == K_COMBO || k == K_SCROLL)
	{
		src = GetWindow(h, GW_HWNDPREV);
		if (!is_label(src))
			return 0;
	}
	raw[0] = 0;
	GetWindowTextA(src, raw, sizeof(raw));
	strip_amp(raw, name, mn);
	return name[0] != 0;
}

static int nchildren(HWND h)
{
	int n = 0;
	HWND c;
	for (c = GetWindow(h, GW_CHILD) ; c ; c = GetWindow(c, GW_HWNDNEXT))
		n++;
	return n;
}

static HWND nth_child(HWND h, int i)
{
	HWND c;
	for (c = GetWindow(h, GW_CHILD) ; c && --i > 0 ; c = GetWindow(c, GW_HWNDNEXT))
		;
	return c;
}

static int is_descendant(HWND parent, HWND h)
{
	for ( ; h ; h = GetParent(h))
		if (h == parent)
			return 1;
	return 0;
}

/******************************** the standard object ********************************/

typedef struct
{
	IAccessibleVtbl* lpVtbl;
	IOleWindowVtbl* ow;
	LONG ref;
	HWND hwnd;
	LONG id;                        /* OBJID_WINDOW, OBJID_CLIENT, OBJID_TITLEBAR, ... */
	int kind;                       /* the client's kind */
} std_acc;

#define ACC(p) ((std_acc*) (p))
#define FROM_OW(p) ((std_acc*) ((char*) (p) - sizeof(void*)))

static HRESULT create_std(HWND h, LONG id, int kind, REFIID riid, void** ppv);

static ITypeInfo* type_info(void);

static HRESULT STDMETHODCALLTYPE a_qi(IAccessible* t, REFIID r, void** p)
{
	if (!p)
		return E_POINTER;
	if (IsEqualIID(r, &k_IID_IUnknown) || IsEqualIID(r, &k_IID_IDispatch) || IsEqualIID(r, IID_ACC))
		*p = t;
	else if (IsEqualIID(r, &k_IID_IOleWindow))
		*p = &ACC(t)->ow;
	else
	{
		*p = NULL;
		return E_NOINTERFACE;
	}
	InterlockedIncrement(&ACC(t)->ref);
	return S_OK;
}

static ULONG STDMETHODCALLTYPE a_addref(IAccessible* t) { return InterlockedIncrement(&ACC(t)->ref); }

static ULONG STDMETHODCALLTYPE a_release(IAccessible* t)
{
	LONG r = InterlockedDecrement(&ACC(t)->ref);
	if (!r)
		HeapFree(GetProcessHeap(), 0, t);
	return r;
}

static HRESULT STDMETHODCALLTYPE a_tic(IAccessible* t, UINT* n)
{
	if (!n)
		return E_INVALIDARG;
	*n = type_info() ? 1 : 0;
	return S_OK;
}

static HRESULT STDMETHODCALLTYPE a_ti(IAccessible* t, UINT i, LCID lcid, ITypeInfo** p)
{
	ITypeInfo* ti = type_info();
	if (!p)
		return E_INVALIDARG;
	*p = NULL;
	if (i || !ti)
		return DISP_E_BADINDEX;
	ITypeInfo_AddRef(ti);
	*p = ti;
	return S_OK;
}

static HRESULT STDMETHODCALLTYPE a_ids(IAccessible* t, REFIID r, LPOLESTR* names, UINT n, LCID lcid, DISPID* ids)
{
	ITypeInfo* ti = type_info();
	return ti ? DispGetIDsOfNames(ti, names, n, ids) : E_NOTIMPL;
}

static HRESULT STDMETHODCALLTYPE a_inv(IAccessible* t, DISPID id, REFIID r, LCID lcid, WORD flags, DISPPARAMS* dp,
		VARIANT* res, EXCEPINFO* ei, UINT* err)
{
	ITypeInfo* ti = type_info();
	return ti ? DispInvoke(t, ti, id, flags, dp, res, ei, err) : E_NOTIMPL;
}

/* VT_I4 child id (VT_EMPTY: the object itself) */
static int child_id(VARIANT v, LONG* id)
{
	if (V_VT(&v) == VT_EMPTY)
		*id = CHILDID_SELF;
	else if (V_VT(&v) == VT_I4)
		*id = V_I4(&v);
	else if (V_VT(&v) == VT_I2)
		*id = V_I2(&v);
	else
		return 0;
	return 1;
}

static LONG child_count(std_acc* a)
{
	switch (a->id)
	{
	case OBJID_WINDOW:
		return 7;
	case OBJID_CLIENT:
		switch (a->kind)
		{
		case K_LIST: return (LONG) SendMessageA(a->hwnd, LB_GETCOUNT, 0, 0);
		case K_COMBO: return 3;
		case K_SCROLL: return 5;
		case K_GENERIC: return nchildren(a->hwnd);
		}
		return 0;
	case OBJID_VSCROLL:
	case OBJID_HSCROLL:
	case OBJID_TITLEBAR:
		return 5;
	case OBJID_MENU:
	{
		HMENU m = (GetWindowLongA(a->hwnd, GWL_STYLE) & WS_CHILD) ? NULL : GetMenu(a->hwnd);
		return m ? GetMenuItemCount(m) : 0;
	}
	}
	return 0;
}

/* the frame parts in a window's child order */
static const LONG frame_ids[8] = { 0, OBJID_SYSMENU, OBJID_TITLEBAR, OBJID_MENU, OBJID_CLIENT, OBJID_VSCROLL,
		OBJID_HSCROLL, OBJID_SIZEGRIP };

static HRESULT STDMETHODCALLTYPE a_parent(IAccessible* t, IDispatch** p)
{
	std_acc* a = ACC(t);
	HWND h = a->hwnd, par;
	if (!p)
		return E_INVALIDARG;
	*p = NULL;
	if (a->id != OBJID_WINDOW)
		return create_std(h, OBJID_WINDOW, 0, &k_IID_IDispatch, (void**) p);
	if (h == GetDesktopWindow())
		return S_FALSE;
	par = (GetWindowLongA(h, GWL_STYLE) & WS_CHILD) ? GetParent(h) : NULL;
	if (!par)
		par = GetDesktopWindow();
	return create_std(par, OBJID_CLIENT, -1, &k_IID_IDispatch, (void**) p);
}

static HRESULT STDMETHODCALLTYPE a_count(IAccessible* t, LONG* n)
{
	if (!n)
		return E_INVALIDARG;
	*n = child_count(ACC(t));
	return S_OK;
}

static HRESULT STDMETHODCALLTYPE a_child(IAccessible* t, VARIANT v, IDispatch** p)
{
	std_acc* a = ACC(t);
	LONG id;
	if (!p)
		return E_INVALIDARG;
	*p = NULL;
	if (!child_id(v, &id) || id < 0 || id > child_count(a))
		return E_INVALIDARG;
	if (id == CHILDID_SELF)
	{
		IAccessible_AddRef(t);
		*p = (IDispatch*) t;
		return S_OK;
	}
	if (a->id == OBJID_WINDOW && id <= 7)
		return create_std(a->hwnd, frame_ids[id], -1, &k_IID_IDispatch, (void**) p);
	if (a->id == OBJID_CLIENT && a->kind == K_GENERIC)
	{
		HWND c = nth_child(a->hwnd, id);
		if (c)
			return create_std(c, OBJID_WINDOW, 0, &k_IID_IDispatch, (void**) p);
	}
	return S_FALSE;                     /* a plain child */
}

static HRESULT STDMETHODCALLTYPE a_name(IAccessible* t, VARIANT v, BSTR* p)
{
	std_acc* a = ACC(t);
	char name[512], mn;
	LONG id;
	if (!p)
		return E_INVALIDARG;
	*p = NULL;
	if (!child_id(v, &id))
		return E_INVALIDARG;
	if (id && a->id == OBJID_CLIENT && a->kind == K_LIST)
	{
		LONG n = (LONG) SendMessageA(a->hwnd, LB_GETTEXTLEN, id - 1, 0);
		if (n < 0 || n >= (LONG) sizeof(name))
			return E_INVALIDARG;
		SendMessageA(a->hwnd, LB_GETTEXT, id - 1, (LPARAM) name);
		*p = bstr(name);
		return S_OK;
	}
	if (id)
		return S_FALSE;
	switch (a->id)
	{
	case OBJID_WINDOW:
	case OBJID_CLIENT:
		if (!window_name(a->hwnd, name, &mn))
			return S_FALSE;
		*p = bstr(name);
		return S_OK;
	case OBJID_VSCROLL: *p = bstr("Vertical"); return S_OK;
	case OBJID_HSCROLL: *p = bstr("Horizontal"); return S_OK;
	case OBJID_SYSMENU: *p = bstr("System"); return S_OK;
	case OBJID_MENU: *p = bstr("Application"); return S_OK;
	}
	return S_FALSE;
}

static HRESULT STDMETHODCALLTYPE a_value(IAccessible* t, VARIANT v, BSTR* p)
{
	std_acc* a = ACC(t);
	char s[1024];
	LONG id;
	if (!p)
		return E_INVALIDARG;
	*p = NULL;
	if (!child_id(v, &id))
		return E_INVALIDARG;
	if (id)
		return S_FALSE;
	switch (a->id)
	{
	case OBJID_CLIENT:
		switch (a->kind)
		{
		case K_EDIT:
			s[0] = 0;
			GetWindowTextA(a->hwnd, s, sizeof(s));
			*p = bstr(s);
			return S_OK;
		case K_COMBO:
		{
			LONG sel = (LONG) SendMessageA(a->hwnd, CB_GETCURSEL, 0, 0);
			s[0] = 0;
			if (sel >= 0 && SendMessageA(a->hwnd, CB_GETLBTEXTLEN, sel, 0) < (LONG) sizeof(s))
				SendMessageA(a->hwnd, CB_GETLBTEXT, sel, (LPARAM) s);
			else
				GetWindowTextA(a->hwnd, s, sizeof(s));
			*p = bstr(s);
			return S_OK;
		}
		case K_SCROLL:
			wsprintfA(s, "%d", GetScrollPos(a->hwnd, SB_CTL));
			*p = bstr(s);
			return S_OK;
		}
		return S_FALSE;
	case OBJID_VSCROLL:
	case OBJID_HSCROLL:
		wsprintfA(s, "%d", GetScrollPos(a->hwnd, a->id == OBJID_VSCROLL ? SB_VERT : SB_HORZ));
		*p = bstr(s);
		return S_OK;
	case OBJID_TITLEBAR:
		s[0] = 0;
		GetWindowTextA(a->hwnd, s, sizeof(s));
		*p = bstr(s);
		return S_OK;
	}
	return S_FALSE;
}

static HRESULT STDMETHODCALLTYPE a_description(IAccessible* t, VARIANT v, BSTR* p)
{
	std_acc* a = ACC(t);
	LONG id;
	const char* s = NULL;
	if (!p)
		return E_INVALIDARG;
	*p = NULL;
	if (!child_id(v, &id))
		return E_INVALIDARG;
	if (id)
		return S_FALSE;
	switch (a->id)
	{
	case OBJID_VSCROLL: s = "Used to change the vertical viewing area"; break;
	case OBJID_HSCROLL: s = "Used to change the horizontal viewing area"; break;
	case OBJID_TITLEBAR: s = "Displays the name of the window and contains controls to manipulate it"; break;
	case OBJID_SYSMENU: s = "Contains commands to manipulate the window"; break;
	}
	if (!s)
		return S_FALSE;
	*p = bstr(s);
	return S_OK;
}

static LONG role_of(std_acc* a, LONG id)
{
	if (id && a->id == OBJID_CLIENT && a->kind == K_LIST)
		return ROLE_SYSTEM_LISTITEM;
	switch (a->id)
	{
	case OBJID_WINDOW: return ROLE_SYSTEM_WINDOW;
	case OBJID_TITLEBAR: return ROLE_SYSTEM_TITLEBAR;
	case OBJID_MENU:
	case OBJID_SYSMENU: return ROLE_SYSTEM_MENUBAR;
	case OBJID_VSCROLL:
	case OBJID_HSCROLL: return ROLE_SYSTEM_SCROLLBAR;
	case OBJID_SIZEGRIP: return ROLE_SYSTEM_GRIP;
	}
	switch (a->kind)
	{
	case K_BUTTON:
		switch (GetWindowLongA(a->hwnd, GWL_STYLE) & 0x0f)
		{
		case BS_CHECKBOX: case BS_AUTOCHECKBOX: case BS_3STATE: case BS_AUTO3STATE: return ROLE_SYSTEM_CHECKBUTTON;
		case BS_RADIOBUTTON: case BS_AUTORADIOBUTTON: return ROLE_SYSTEM_RADIOBUTTON;
		case BS_GROUPBOX: return ROLE_SYSTEM_GROUPING;
		}
		return ROLE_SYSTEM_PUSHBUTTON;
	case K_EDIT: return ROLE_SYSTEM_TEXT;
	case K_STATIC: return ROLE_SYSTEM_STATICTEXT;
	case K_LIST: return ROLE_SYSTEM_LIST;
	case K_COMBO: return ROLE_SYSTEM_COMBOBOX;
	case K_SCROLL: return ROLE_SYSTEM_SCROLLBAR;
	}
	return ROLE_SYSTEM_CLIENT;
}

static HRESULT STDMETHODCALLTYPE a_role(IAccessible* t, VARIANT v, VARIANT* p)
{
	LONG id;
	if (!p)
		return E_INVALIDARG;
	VariantInit(p);
	if (!child_id(v, &id))
		return E_INVALIDARG;
	V_VT(p) = VT_I4;
	V_I4(p) = role_of(ACC(t), id);
	return S_OK;
}

static LONG state_of(std_acc* a, LONG id)
{
	HWND h = a->hwnd;
	DWORD style = GetWindowLongA(h, GWL_STYLE);
	LONG s = 0;
	if (id && a->id == OBJID_CLIENT && a->kind == K_LIST)
	{
		s = STATE_SYSTEM_SELECTABLE | STATE_SYSTEM_FOCUSABLE;
		if (SendMessageA(h, LB_GETSEL, id - 1, 0) > 0)
			s |= STATE_SYSTEM_SELECTED;
		return s;
	}
	if (!IsWindowVisible(h))
		s |= STATE_SYSTEM_INVISIBLE;
	if (!IsWindowEnabled(h))
		s |= STATE_SYSTEM_UNAVAILABLE;
	switch (a->id)
	{
	case OBJID_WINDOW:
		s |= STATE_SYSTEM_FOCUSABLE;
		if (!(style & WS_CHILD))
		{
			if (style & WS_THICKFRAME)
				s |= STATE_SYSTEM_SIZEABLE;
			if ((style & WS_CAPTION) == WS_CAPTION)
				s |= STATE_SYSTEM_MOVEABLE;
		}
		if (GetFocus() == h)
			s |= STATE_SYSTEM_FOCUSED;
		return s;
	case OBJID_CLIENT:
		if (a->kind == K_STATIC)
			return (s & ~STATE_SYSTEM_UNAVAILABLE) | STATE_SYSTEM_READONLY;
		s |= STATE_SYSTEM_FOCUSABLE;
		if (GetFocus() == h)
			s |= STATE_SYSTEM_FOCUSED;
		if (a->kind == K_BUTTON)
		{
			LRESULT st = SendMessageA(h, BM_GETSTATE, 0, 0);
			if ((st & 3) == BST_CHECKED)
				s |= STATE_SYSTEM_CHECKED;
			else if ((st & 3) == BST_INDETERMINATE)
				s |= STATE_SYSTEM_MIXED;
			if (st & BST_PUSHED)
				s |= STATE_SYSTEM_PRESSED;
			if ((style & 0x0f) == BS_DEFPUSHBUTTON)
				s |= STATE_SYSTEM_DEFAULT;
		}
		if (a->kind == K_EDIT && (style & ES_READONLY))
			s |= STATE_SYSTEM_READONLY;
		return s;
	case OBJID_TITLEBAR:
		return (style & WS_CAPTION) == WS_CAPTION ? (s & ~STATE_SYSTEM_UNAVAILABLE) | STATE_SYSTEM_FOCUSABLE
				: STATE_SYSTEM_INVISIBLE;
	case OBJID_VSCROLL:
		return style & WS_VSCROLL ? 0 : STATE_SYSTEM_INVISIBLE;
	case OBJID_HSCROLL:
		return style & WS_HSCROLL ? 0 : STATE_SYSTEM_INVISIBLE;
	case OBJID_MENU:
		return !(style & WS_CHILD) && GetMenu(h) ? 0 : STATE_SYSTEM_INVISIBLE;
	case OBJID_SYSMENU:
		/* (98 reports the system menu bar invisible) */
		return STATE_SYSTEM_INVISIBLE;
	case OBJID_SIZEGRIP:
		return (style & (WS_VSCROLL | WS_HSCROLL)) == (WS_VSCROLL | WS_HSCROLL) ? 0 : STATE_SYSTEM_INVISIBLE;
	}
	return s;
}

static HRESULT STDMETHODCALLTYPE a_state(IAccessible* t, VARIANT v, VARIANT* p)
{
	LONG id;
	if (!p)
		return E_INVALIDARG;
	VariantInit(p);
	if (!child_id(v, &id))
		return E_INVALIDARG;
	V_VT(p) = VT_I4;
	V_I4(p) = state_of(ACC(t), id);
	return S_OK;
}

static HRESULT STDMETHODCALLTYPE a_help(IAccessible* t, VARIANT v, BSTR* p)
{
	if (!p)
		return E_INVALIDARG;
	*p = NULL;
	return ACC(t)->id == OBJID_WINDOW ? DISP_E_MEMBERNOTFOUND : S_FALSE;
}

static HRESULT STDMETHODCALLTYPE a_helptopic(IAccessible* t, BSTR* file, VARIANT v, LONG* topic)
{
	if (file)
		*file = NULL;
	if (topic)
		*topic = -1;
	return DISP_E_MEMBERNOTFOUND;
}

static HRESULT STDMETHODCALLTYPE a_shortcut(IAccessible* t, VARIANT v, BSTR* p)
{
	std_acc* a = ACC(t);
	char name[512], mn, s[16];
	LONG id;
	if (!p)
		return E_INVALIDARG;
	*p = NULL;
	if (!child_id(v, &id))
		return E_INVALIDARG;
	if (id || (a->id != OBJID_WINDOW && a->id != OBJID_CLIENT))
		return S_FALSE;
	window_name(a->hwnd, name, &mn);
	if (!mn)
		return S_FALSE;
	wsprintfA(s, "Alt+%c", mn);
	*p = bstr(s);
	return S_OK;
}

static HRESULT STDMETHODCALLTYPE a_focus(IAccessible* t, VARIANT* p)
{
	std_acc* a = ACC(t);
	HWND f = GetFocus();
	if (!p)
		return E_INVALIDARG;
	VariantInit(p);
	if (!f || !is_descendant(a->hwnd, f))
		return S_FALSE;
	if (f == a->hwnd)
	{
		V_VT(p) = VT_I4;
		V_I4(p) = CHILDID_SELF;
		return S_OK;
	}
	if (a->id != OBJID_CLIENT)
		return S_FALSE;
	/* the child window that has (or holds) the focus */
	while (GetParent(f) != a->hwnd)
		f = GetParent(f);
	V_VT(p) = VT_DISPATCH;
	return create_std(f, OBJID_WINDOW, 0, &k_IID_IDispatch, (void**) &V_DISPATCH(p));
}

static HRESULT STDMETHODCALLTYPE a_selection(IAccessible* t, VARIANT* p)
{
	std_acc* a = ACC(t);
	if (!p)
		return E_INVALIDARG;
	VariantInit(p);
	if (a->id == OBJID_CLIENT && a->kind == K_LIST)
	{
		LONG sel = (LONG) SendMessageA(a->hwnd, LB_GETCURSEL, 0, 0);
		if (sel >= 0)
		{
			V_VT(p) = VT_I4;
			V_I4(p) = sel + 1;
			return S_OK;
		}
	}
	return S_FALSE;
}

static HRESULT STDMETHODCALLTYPE a_defaction(IAccessible* t, VARIANT v, BSTR* p)
{
	std_acc* a = ACC(t);
	LONG id;
	if (!p)
		return E_INVALIDARG;
	*p = NULL;
	if (!child_id(v, &id))
		return E_INVALIDARG;
	if (id && a->id == OBJID_CLIENT && a->kind == K_LIST)
	{
		*p = bstr("Double Click");
		return S_OK;
	}
	if (a->id == OBJID_CLIENT)
	{
		switch (a->kind)
		{
		case K_BUTTON:
		{
			LONG r = role_of(a, 0);
			if (r == ROLE_SYSTEM_GROUPING)
				return DISP_E_MEMBERNOTFOUND;
			if (!IsWindowEnabled(a->hwnd))
				return S_FALSE;
			if (r == ROLE_SYSTEM_PUSHBUTTON)
				*p = bstr("Press");
			else if (r == ROLE_SYSTEM_CHECKBUTTON)
				*p = bstr((SendMessageA(a->hwnd, BM_GETCHECK, 0, 0) & 3) == BST_CHECKED ? "Uncheck" : "Check");
			else
				*p = bstr("Check");
			return S_OK;
		}
		case K_LIST:
		case K_COMBO:
		case K_SCROLL:
			return DISP_E_MEMBERNOTFOUND;
		}
		return S_FALSE;
	}
	if (a->id == OBJID_WINDOW)
		return S_FALSE;
	return DISP_E_MEMBERNOTFOUND;
}

static HRESULT STDMETHODCALLTYPE a_select(IAccessible* t, LONG flags, VARIANT v)
{
	std_acc* a = ACC(t);
	LONG id;
	if (!child_id(v, &id))
		return E_INVALIDARG;
	if (id && a->id == OBJID_CLIENT && a->kind == K_LIST)
	{
		if (flags & (SELFLAG_TAKESELECTION | SELFLAG_TAKEFOCUS))
			SendMessageA(a->hwnd, LB_SETCURSEL, id - 1, 0);
		return S_OK;
	}
	if (!id && (flags & SELFLAG_TAKEFOCUS) && (a->id == OBJID_WINDOW || a->id == OBJID_CLIENT))
	{
		SetFocus(a->hwnd);
		return S_OK;
	}
	return DISP_E_MEMBERNOTFOUND;
}

/* where a frame part is (screen coordinates); 0 when the window has none */
static int frame_rect(std_acc* a, RECT* r)
{
	RECT w, c;
	POINT o = { 0, 0 };
	DWORD style = GetWindowLongA(a->hwnd, GWL_STYLE);
	GetWindowRect(a->hwnd, &w);
	GetClientRect(a->hwnd, &c);
	ClientToScreen(a->hwnd, &o);
	OffsetRect(&c, o.x, o.y);
	switch (a->id)
	{
	case OBJID_VSCROLL:
		if (!(style & WS_VSCROLL))
			return 0;
		SetRect(r, c.right, c.top, c.right + GetSystemMetrics(SM_CXVSCROLL), c.bottom);
		return 1;
	case OBJID_HSCROLL:
		if (!(style & WS_HSCROLL))
			return 0;
		SetRect(r, c.left, c.bottom, c.right, c.bottom + GetSystemMetrics(SM_CYHSCROLL));
		return 1;
	case OBJID_SIZEGRIP:
		if ((style & (WS_VSCROLL | WS_HSCROLL)) != (WS_VSCROLL | WS_HSCROLL))
			return 0;
		SetRect(r, c.right, c.bottom, c.right + GetSystemMetrics(SM_CXVSCROLL), c.bottom + GetSystemMetrics(SM_CYHSCROLL));
		return 1;
	case OBJID_TITLEBAR:
	{
		int fx, fy;
		if ((style & WS_CAPTION) != WS_CAPTION)
			return 0;
		fx = GetSystemMetrics(style & WS_THICKFRAME ? SM_CXFRAME : SM_CXDLGFRAME);
		fy = GetSystemMetrics(style & WS_THICKFRAME ? SM_CYFRAME : SM_CYDLGFRAME);
		/* after the system menu icon, as 98 measures it */
		SetRect(r, w.left + fx + (style & WS_SYSMENU ? GetSystemMetrics(SM_CXSIZE) : 0), w.top + fy, w.right - fx,
				w.top + fy + GetSystemMetrics(SM_CYCAPTION));
		return 1;
	}
	case OBJID_MENU:
	{
		if ((style & WS_CHILD) || !GetMenu(a->hwnd))
			return 0;
		SetRect(r, c.left, c.top - GetSystemMetrics(SM_CYMENU), c.right, c.top);
		return 1;
	}
	}
	return 0;
}

static HRESULT STDMETHODCALLTYPE a_location(IAccessible* t, LONG* x, LONG* y, LONG* cx, LONG* cy, VARIANT v)
{
	std_acc* a = ACC(t);
	RECT r;
	LONG id;
	if (!x || !y || !cx || !cy)
		return E_INVALIDARG;
	*x = *y = *cx = *cy = 0;
	if (!child_id(v, &id))
		return E_INVALIDARG;
	if (id && a->id == OBJID_CLIENT && a->kind == K_LIST)
	{
		POINT o = { 0, 0 };
		if (SendMessageA(a->hwnd, LB_GETITEMRECT, id - 1, (LPARAM) &r) == LB_ERR)
			return E_INVALIDARG;
		ClientToScreen(a->hwnd, &o);
		OffsetRect(&r, o.x, o.y);
	}
	else if (id)
		return S_FALSE;
	else if (a->id == OBJID_WINDOW)
		GetWindowRect(a->hwnd, &r);
	else if (a->id == OBJID_CLIENT)
	{
		POINT o = { 0, 0 };
		GetClientRect(a->hwnd, &r);
		ClientToScreen(a->hwnd, &o);
		OffsetRect(&r, o.x, o.y);
	}
	else if (!frame_rect(a, &r))
		return S_FALSE;
	*x = r.left;
	*y = r.top;
	*cx = r.right - r.left;
	*cy = r.bottom - r.top;
	return S_OK;
}

static HRESULT STDMETHODCALLTYPE a_navigate(IAccessible* t, LONG dir, VARIANT start, VARIANT* p)
{
	std_acc* a = ACC(t);
	LONG id, n;
	HWND h = NULL;
	if (!p)
		return E_INVALIDARG;
	VariantInit(p);
	if (!child_id(start, &id))
		return E_INVALIDARG;
	n = child_count(a);
	if (id == CHILDID_SELF)
	{
		if (dir == NAVDIR_FIRSTCHILD || dir == NAVDIR_LASTCHILD)
		{
			if (!n)
				return S_FALSE;
			V_VT(&start) = VT_I4;
			V_I4(&start) = dir == NAVDIR_FIRSTCHILD ? 1 : n;
			if (a_child(t, start, &V_DISPATCH(p)) == S_OK)
				V_VT(p) = VT_DISPATCH;
			else
			{
				V_VT(p) = VT_I4;
				V_I4(p) = V_I4(&start);
			}
			return S_OK;
		}
		/* a window among its sibling windows */
		if (a->id != OBJID_WINDOW || !(GetWindowLongA(a->hwnd, GWL_STYLE) & WS_CHILD))
			return S_FALSE;
		if (dir == NAVDIR_NEXT)
			h = GetWindow(a->hwnd, GW_HWNDNEXT);
		else if (dir == NAVDIR_PREVIOUS)
			h = GetWindow(a->hwnd, GW_HWNDPREV);
		if (!h)
			return S_FALSE;
		V_VT(p) = VT_DISPATCH;
		return create_std(h, OBJID_WINDOW, 0, &k_IID_IDispatch, (void**) &V_DISPATCH(p));
	}
	if (dir == NAVDIR_NEXT || dir == NAVDIR_PREVIOUS)
	{
		id += dir == NAVDIR_NEXT ? 1 : -1;
		if (id < 1 || id > n)
			return S_FALSE;
		V_VT(&start) = VT_I4;
		V_I4(&start) = id;
		if (a_child(t, start, &V_DISPATCH(p)) == S_OK)
			V_VT(p) = VT_DISPATCH;
		else
		{
			V_VT(p) = VT_I4;
			V_I4(p) = id;
		}
		return S_OK;
	}
	return S_FALSE;
}

static HRESULT STDMETHODCALLTYPE a_hittest(IAccessible* t, LONG x, LONG y, VARIANT* p)
{
	std_acc* a = ACC(t);
	RECT r;
	POINT pt;
	if (!p)
		return E_INVALIDARG;
	VariantInit(p);
	pt.x = x;
	pt.y = y;
	if (a->id == OBJID_WINDOW)
	{
		GetWindowRect(a->hwnd, &r);
		if (!PtInRect(&r, pt))
			return S_FALSE;
		ScreenToClient(a->hwnd, &pt);
		GetClientRect(a->hwnd, &r);
		if (PtInRect(&r, pt))
		{
			V_VT(p) = VT_DISPATCH;
			return create_std(a->hwnd, OBJID_CLIENT, -1, &k_IID_IDispatch, (void**) &V_DISPATCH(p));
		}
		V_VT(p) = VT_I4;
		V_I4(p) = CHILDID_SELF;
		return S_OK;
	}
	if (a->id != OBJID_CLIENT)
	{
		if (!frame_rect(a, &r) || !PtInRect(&r, pt))
			return S_FALSE;
		V_VT(p) = VT_I4;
		V_I4(p) = CHILDID_SELF;
		return S_OK;
	}
	ScreenToClient(a->hwnd, &pt);
	GetClientRect(a->hwnd, &r);
	if (!PtInRect(&r, pt))
		return S_FALSE;
	if (a->kind == K_GENERIC)
	{
		HWND c = ChildWindowFromPoint(a->hwnd, pt);
		if (c && c != a->hwnd && IsWindowVisible(c))
		{
			V_VT(p) = VT_DISPATCH;
			return create_std(c, OBJID_WINDOW, 0, &k_IID_IDispatch, (void**) &V_DISPATCH(p));
		}
	}
	V_VT(p) = VT_I4;
	V_I4(p) = CHILDID_SELF;
	if (a->kind == K_LIST)
	{
		LONG n = (LONG) SendMessageA(a->hwnd, LB_GETCOUNT, 0, 0), i;
		for (i = 0 ; i < n ; i++)
			if (SendMessageA(a->hwnd, LB_GETITEMRECT, i, (LPARAM) &r) != LB_ERR && PtInRect(&r, pt))
			{
				V_I4(p) = i + 1;
				break;
			}
	}
	return S_OK;
}

static HRESULT STDMETHODCALLTYPE a_dodefault(IAccessible* t, VARIANT v)
{
	std_acc* a = ACC(t);
	LONG id;
	if (!child_id(v, &id))
		return E_INVALIDARG;
	if (!id && a->id == OBJID_CLIENT && a->kind == K_BUTTON && role_of(a, 0) != ROLE_SYSTEM_GROUPING)
	{
		if (!IsWindowEnabled(a->hwnd))
			return S_FALSE;
		PostMessageA(a->hwnd, BM_CLICK, 0, 0);
		return S_OK;
	}
	return DISP_E_MEMBERNOTFOUND;
}

static HRESULT STDMETHODCALLTYPE a_putname(IAccessible* t, VARIANT v, BSTR b)
{
	return DISP_E_MEMBERNOTFOUND;
}

static HRESULT STDMETHODCALLTYPE a_putvalue(IAccessible* t, VARIANT v, BSTR b)
{
	std_acc* a = ACC(t);
	LONG id;
	char s[1024];
	if (!child_id(v, &id))
		return E_INVALIDARG;
	if (id || a->id != OBJID_CLIENT || a->kind != K_EDIT)
		return DISP_E_MEMBERNOTFOUND;
	s[0] = 0;
	if (b)
		WideCharToMultiByte(CP_ACP, 0, b, -1, s, sizeof(s), NULL, NULL);
	SetWindowTextA(a->hwnd, s);
	return S_OK;
}

static IAccessibleVtbl acc_vtbl = { a_qi, a_addref, a_release, a_tic, a_ti, a_ids, a_inv, a_parent, a_count, a_child,
	a_name, a_value, a_description, a_role, a_state, a_help, a_helptopic, a_shortcut, a_focus, a_selection,
	a_defaction, a_select, a_location, a_navigate, a_hittest, a_dodefault, a_putname, a_putvalue };

static HRESULT STDMETHODCALLTYPE ow_qi(IOleWindow* t, REFIID r, void** p) { return a_qi((IAccessible*) FROM_OW(t), r, p); }
static ULONG STDMETHODCALLTYPE ow_addref(IOleWindow* t) { return a_addref((IAccessible*) FROM_OW(t)); }
static ULONG STDMETHODCALLTYPE ow_release(IOleWindow* t) { return a_release((IAccessible*) FROM_OW(t)); }
static HRESULT STDMETHODCALLTYPE ow_getwindow(IOleWindow* t, HWND* p)
{
	if (!p)
		return E_INVALIDARG;
	*p = FROM_OW(t)->hwnd;
	return S_OK;
}
static HRESULT STDMETHODCALLTYPE ow_csh(IOleWindow* t, BOOL f) { return E_NOTIMPL; }
static IOleWindowVtbl ow_vtbl = { ow_qi, ow_addref, ow_release, ow_getwindow, ow_csh };

/* kind: the client's kind, or -1 to take it from the window class */
static HRESULT create_std(HWND h, LONG id, int kind, REFIID riid, void** ppv)
{
	std_acc* a;
	HRESULT r;
	if (!ppv)
		return E_INVALIDARG;
	*ppv = NULL;
	if (!IsWindow(h))
		return E_FAIL;
	if (id != OBJID_WINDOW && id != OBJID_CLIENT && id != OBJID_TITLEBAR && id != OBJID_MENU && id != OBJID_SYSMENU
			&& id != OBJID_VSCROLL && id != OBJID_HSCROLL && id != OBJID_SIZEGRIP)
		return E_NOTIMPL;
	a = (std_acc*) HeapAlloc(GetProcessHeap(), 0, sizeof(std_acc));
	if (!a)
		return E_OUTOFMEMORY;
	a->lpVtbl = &acc_vtbl;
	a->ow = &ow_vtbl;
	a->ref = 1;
	a->hwnd = h;
	a->id = id;
	a->kind = kind >= 0 && id == OBJID_CLIENT ? kind : kind_of(h);
	if (h == GetDesktopWindow())
		a->kind = K_GENERIC;
	r = a_qi((IAccessible*) a, riid, ppv);
	a_release((IAccessible*) a);
	return r;
}

X95 HRESULT WINAPI x95_CreateStdAccessibleObject(HWND hwnd, LONG id, REFIID riid, void** ppv)
{
	return create_std(hwnd, id, -1, riid, ppv);
}

X95 HRESULT WINAPI x95_CreateStdAccessibleProxyA(HWND hwnd, LPCSTR cls, LONG id, REFIID riid, void** ppv)
{
	return create_std(hwnd, id, cls ? kind_of_class(cls) : -1, riid, ppv);
}

X95 HRESULT WINAPI x95_CreateStdAccessibleProxyW(HWND hwnd, LPCWSTR cls, LONG id, REFIID riid, void** ppv)
{
	char s[128] = "";
	if (cls)
		WideCharToMultiByte(CP_ACP, 0, cls, -1, s, sizeof(s), NULL, NULL);
	return create_std(hwnd, id, cls ? kind_of_class(s) : -1, riid, ppv);
}

/******************************** the type library ********************************/

static ITypeLib* tlib;
static ITypeInfo* tinfo;

/* IAccessible's type library, registered (once) so COM can marshal the interface */
static ITypeLib* type_lib(void)
{
	WCHAR path[MAX_PATH];
	char a[MAX_PATH];
	if (tlib)
		return tlib;
	if (!GetModuleFileNameA(self, a, sizeof(a)))
		return NULL;
	MultiByteToWideChar(CP_ACP, 0, a, -1, path, MAX_PATH);
	if (LoadTypeLib(path, &tlib) != S_OK)
		tlib = NULL;
	return tlib;
}

static ITypeInfo* type_info(void)
{
	if (!tinfo && type_lib() && ITypeLib_GetTypeInfoOfGuid(tlib, IID_ACC, &tinfo) != S_OK)
		tinfo = NULL;
	return tinfo;
}

static int registered;
static void register_tlib(void)
{
	WCHAR path[MAX_PATH];
	char a[MAX_PATH];
	HKEY k;
	if (registered)
		return;
	registered = 1;
	/* already registered with this DLL? */
	if (RegOpenKeyA(HKEY_CLASSES_ROOT, "Interface\\{618736E0-3C3D-11CF-810C-00AA00389B71}\\ProxyStubClsid32", &k)
			== ERROR_SUCCESS)
	{
		char cur[MAX_PATH];
		LONG n = sizeof(cur);
		RegCloseKey(k);
		GetModuleFileNameA(self, a, sizeof(a));
		if (RegQueryValueA(HKEY_CLASSES_ROOT, "TypeLib\\{1EA4DBF0-3C3B-11CF-810C-00AA00389B71}\\1.1\\0\\win32", cur, &n)
				== ERROR_SUCCESS && !lstrcmpiA(cur, a))
			return;
	}
	if (!type_lib() || !GetModuleFileNameA(self, a, sizeof(a)))
		return;
	MultiByteToWideChar(CP_ACP, 0, a, -1, path, MAX_PATH);
	RegisterTypeLib(tlib, path, NULL);
}

X95 HRESULT WINAPI x95_DllRegisterServer(void)
{
	registered = 0;
	register_tlib();
	return type_lib() ? S_OK : 0x80040200;   /* SELFREG_E_TYPELIB */
}

X95 HRESULT WINAPI x95_DllUnregisterServer(void)
{
	return S_OK;
}

/******************************** LresultFromObject / ObjectFromLresult ********************************/

/* the marshal data goes into shared memory named by a global atom; the LRESULT is the atom */
#define PENDING 16
static struct { ATOM atom; HANDLE map; } pending[PENDING];
static int next_pending;
static LONG serial;

static void drop_pending(int i, int release)
{
	char name[64];
	if (!pending[i].map)
		return;
	/* not taken by anyone: free the marshal data */
	if (release && GlobalGetAtomNameA(pending[i].atom, name, sizeof(name)))
	{
		DWORD* d = (DWORD*) MapViewOfFile(pending[i].map, FILE_MAP_READ, 0, 0, 0);
		if (d)
		{
			HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, d[0]);
			IStream* s = NULL;
			if (g)
			{
				memcpy(GlobalLock(g), d + 1, d[0]);
				GlobalUnlock(g);
				if (CreateStreamOnHGlobal(g, TRUE, &s) == S_OK)
				{
					CoReleaseMarshalData(s);
					IStream_Release(s);
				}
				else
					GlobalFree(g);
			}
			UnmapViewOfFile(d);
		}
		GlobalDeleteAtom(pending[i].atom);
	}
	CloseHandle(pending[i].map);
	pending[i].map = NULL;
}

X95 LRESULT WINAPI x95_LresultFromObject(REFIID riid, WPARAM wParam, LPUNKNOWN punk)
{
	IUnknown* itf = NULL;
	IStream* s = NULL;
	HGLOBAL g = NULL;
	HRESULT r;
	STATSTG st;
	DWORD size, *d;
	char name[64];
	int i;
	if (!punk || !riid)
		return E_INVALIDARG;
	r = IUnknown_QueryInterface(punk, riid, (void**) &itf);
	if (r != S_OK)
		return r;
	if (IsEqualIID(riid, IID_ACC))
		register_tlib();
	r = CreateStreamOnHGlobal(NULL, TRUE, &s);
	if (r == S_OK)
		r = CoMarshalInterface(s, riid, itf, MSHCTX_LOCAL, NULL, MSHLFLAGS_NORMAL);
	IUnknown_Release(itf);
	if (r != S_OK)
	{
		if (s)
			IStream_Release(s);
		return r;
	}
	IStream_Stat(s, &st, STATFLAG_NONAME);
	size = st.cbSize.LowPart;
	GetHGlobalFromStream(s, &g);
	i = next_pending;
	next_pending = (next_pending + 1) % PENDING;
	drop_pending(i, 1);
	wsprintfA(name, "KexOleacc%08lx_%08lx", GetCurrentProcessId(), (DWORD) InterlockedIncrement(&serial));
	pending[i].map = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, size + 4, name);
	d = pending[i].map ? (DWORD*) MapViewOfFile(pending[i].map, FILE_MAP_WRITE, 0, 0, 0) : NULL;
	pending[i].atom = d ? GlobalAddAtomA(name) : 0;
	if (!pending[i].atom)
	{
		if (d)
			UnmapViewOfFile(d);
		if (pending[i].map)
			CloseHandle(pending[i].map);
		pending[i].map = NULL;
		/* undo the marshaling */
		{
			LARGE_INTEGER zero;
			zero.QuadPart = 0;
			IStream_Seek(s, zero, STREAM_SEEK_SET, NULL);
			CoReleaseMarshalData(s);
		}
		IStream_Release(s);
		return E_OUTOFMEMORY;
	}
	d[0] = size;
	memcpy(d + 1, GlobalLock(g), size);
	GlobalUnlock(g);
	UnmapViewOfFile(d);
	IStream_Release(s);
	return pending[i].atom;
}

X95 HRESULT WINAPI x95_ObjectFromLresult(LRESULT l, REFIID riid, WPARAM wParam, void** ppv)
{
	char name[64];
	HANDLE map;
	DWORD* d;
	HGLOBAL g;
	IStream* s = NULL;
	HRESULT r;
	ATOM atom = (ATOM) l;
	if (!ppv || !riid)
		return E_INVALIDARG;
	*ppv = NULL;
	/* (98: STG_E_READFAULT for an LRESULT that names no marshal data, or one already taken) */
	if (l < 0xC000 || l > 0xFFFF || !GlobalGetAtomNameA(atom, name, sizeof(name)) || memcmp(name, "KexOleacc", 9))
		return STG_E_READFAULT;
	map = OpenFileMappingA(FILE_MAP_READ, FALSE, name);
	if (!map)
		return STG_E_READFAULT;
	GlobalDeleteAtom(atom);
	d = (DWORD*) MapViewOfFile(map, FILE_MAP_READ, 0, 0, 0);
	if (!d)
	{
		CloseHandle(map);
		return STG_E_READFAULT;
	}
	if (IsEqualIID(riid, IID_ACC))
		register_tlib();
	g = GlobalAlloc(GMEM_MOVEABLE, d[0] ? d[0] : 1);
	if (!g)
		r = E_OUTOFMEMORY;
	else
	{
		memcpy(GlobalLock(g), d + 1, d[0]);
		GlobalUnlock(g);
		r = CreateStreamOnHGlobal(g, TRUE, &s);
		if (r == S_OK)
		{
			r = CoUnmarshalInterface(s, riid, ppv);
			IStream_Release(s);
		}
		else
			GlobalFree(g);
	}
	UnmapViewOfFile(d);
	CloseHandle(map);
	return r;
}

/******************************** finding objects ********************************/

#ifndef WM_GETOBJECT
#define WM_GETOBJECT 0x003D
#endif

X95 HRESULT WINAPI x95_AccessibleObjectFromWindow(HWND hwnd, DWORD id, REFIID riid, void** ppv)
{
	DWORD_PTR l = 0;
	if (!ppv)
		return E_INVALIDARG;
	*ppv = NULL;
	if (!IsWindow(hwnd))
		return E_FAIL;
	if (SendMessageTimeoutA(hwnd, WM_GETOBJECT, 0, (LPARAM) (LONG) id, SMTO_ABORTIFHUNG, 10000, &l) && (LRESULT) l > 0)
		return x95_ObjectFromLresult((LRESULT) l, riid, 0, ppv);
	return create_std(hwnd, (LONG) id, -1, riid, ppv);
}

X95 HRESULT WINAPI x95_AccessibleObjectFromEvent(HWND hwnd, DWORD id, DWORD child, IAccessible** ppacc, VARIANT* pvar)
{
	IAccessible* a = NULL;
	IDispatch* d = NULL;
	HRESULT r;
	if (!ppacc || !pvar)
		return E_INVALIDARG;
	*ppacc = NULL;
	VariantInit(pvar);
	r = x95_AccessibleObjectFromWindow(hwnd, id, IID_ACC, (void**) &a);
	if (r != S_OK)
		return r;
	V_VT(pvar) = VT_I4;
	V_I4(pvar) = (LONG) child;
	if (child)
	{
		r = IAccessible_get_accChild(a, *pvar, &d);
		if (r == S_OK && d)
		{
			IAccessible* c = NULL;
			IDispatch_QueryInterface(d, IID_ACC, (void**) &c);
			IDispatch_Release(d);
			if (c)
			{
				IAccessible_Release(a);
				a = c;
				V_I4(pvar) = CHILDID_SELF;
			}
		}
	}
	*ppacc = a;
	return S_OK;
}

X95 HRESULT WINAPI x95_AccessibleObjectFromPoint(POINT pt, IAccessible** ppacc, VARIANT* pvar)
{
	IAccessible* a = NULL;
	HRESULT r;
	HWND h;
	int depth;
	if (!ppacc || !pvar)
		return E_INVALIDARG;
	*ppacc = NULL;
	VariantInit(pvar);
	h = WindowFromPoint(pt);
	if (!h)
		return E_FAIL;
	r = x95_AccessibleObjectFromWindow(h, OBJID_CLIENT, IID_ACC, (void**) &a);
	if (r != S_OK)
		return r;
	for (depth = 0 ; depth < 32 ; depth++)
	{
		VARIANT v;
		IAccessible* c = NULL;
		VariantInit(&v);
		r = IAccessible_accHitTest(a, pt.x, pt.y, &v);
		if (r != S_OK || V_VT(&v) != VT_DISPATCH)
		{
			if (r == S_OK && V_VT(&v) == VT_I4)
				*pvar = v;
			else
			{
				VariantClear(&v);
				V_VT(pvar) = VT_I4;
				V_I4(pvar) = CHILDID_SELF;
			}
			break;
		}
		if (V_DISPATCH(&v))
			IDispatch_QueryInterface(V_DISPATCH(&v), IID_ACC, (void**) &c);
		VariantClear(&v);
		if (!c)
		{
			V_VT(pvar) = VT_I4;
			V_I4(pvar) = CHILDID_SELF;
			break;
		}
		IAccessible_Release(a);
		a = c;
	}
	*ppacc = a;
	return S_OK;
}

X95 HRESULT WINAPI x95_AccessibleChildren(IAccessible* acc, LONG start, LONG count, VARIANT* out, LONG* got)
{
	LONG n = 0, i, k = 0;
	HRESULT r;
	if (!acc || !out || !got || start < 0 || count < 0)
		return E_INVALIDARG;
	*got = 0;
	r = IAccessible_get_accChildCount(acc, &n);
	if (FAILED(r))
		return r;
	for (i = start + 1 ; i <= n && k < count ; i++, k++)
	{
		VARIANT v;
		IDispatch* d = NULL;
		VariantInit(&out[k]);
		VariantInit(&v);
		V_VT(&v) = VT_I4;
		V_I4(&v) = i;
		if (IAccessible_get_accChild(acc, v, &d) == S_OK && d)
		{
			V_VT(&out[k]) = VT_DISPATCH;
			V_DISPATCH(&out[k]) = d;
		}
		else
		{
			V_VT(&out[k]) = VT_I4;
			V_I4(&out[k]) = i;
		}
	}
	*got = k;
	return k < count ? S_FALSE : S_OK;
}

X95 HRESULT WINAPI x95_WindowFromAccessibleObject(IAccessible* acc, HWND* phwnd)
{
	IAccessible* cur;
	int depth;
	if (!phwnd)
		return E_INVALIDARG;
	*phwnd = NULL;
	if (!acc)
		return E_INVALIDARG;
	cur = acc;
	IAccessible_AddRef(cur);
	for (depth = 0 ; depth < 64 ; depth++)
	{
		IOleWindow* ow = NULL;
		IDispatch* d = NULL;
		IAccessible* next = NULL;
		if (IAccessible_QueryInterface(cur, &k_IID_IOleWindow, (void**) &ow) == S_OK && ow)
		{
			HRESULT r = IOleWindow_GetWindow(ow, phwnd);
			IOleWindow_Release(ow);
			IAccessible_Release(cur);
			return r;
		}
		if (IAccessible_get_accParent(cur, &d) != S_OK || !d)
			break;
		IDispatch_QueryInterface(d, IID_ACC, (void**) &next);
		IDispatch_Release(d);
		IAccessible_Release(cur);
		cur = next;
		if (!cur)
			return S_FALSE;
	}
	IAccessible_Release(cur);
	return S_FALSE;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
	{
		self = h;
		DisableThreadLibraryCalls(h);
	}
	else if (reason == DLL_PROCESS_DETACH)
	{
		int i;
		for (i = 0 ; i < PENDING ; i++)
			if (pending[i].map)
				CloseHandle(pending[i].map);      /* (COM may be gone already: no CoReleaseMarshalData here) */
	}
	return TRUE;
}
