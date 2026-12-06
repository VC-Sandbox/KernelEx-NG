/*
 *  k98acc - OLEACC test (GPL v2): role and state texts, version, the standard accessible objects of a window and
 *  of common controls (CreateStdAccessibleObject, AccessibleObjectFromWindow), WM_GETOBJECT with
 *  LresultFromObject/ObjectFromLresult in the process and from another one, AccessibleChildren,
 *  AccessibleObjectFromPoint, WindowFromAccessibleObject. Windows 98 SE's own OLEACC, or on Windows 95 KernelEx's
 *  aux95 one. Output k98acc.log in the EXE's folder. Build (no SSE, Windows 4.0):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,windows:4.0 -o k98acc.exe k98acc.c
 *      -loleacc -loleaut32 -lole32 -luuid -luser32 -lgdi32 -lkernel32
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleacc.h>
#include <stdio.h>
#include <string.h>

static FILE* g;
static HWND main_wnd, custom_wnd;
#define P(...) do { fprintf(g, __VA_ARGS__); fprintf(g, "\n"); fflush(g); } while (0)

/******************************** a custom accessible object ********************************/

typedef struct { IAccessibleVtbl* v; LONG ref; } custom_acc;
static HRESULT STDMETHODCALLTYPE c_qi(IAccessible* t, REFIID r, void** p)
{
	if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID_IAccessible))
	{
		*p = t;
		IAccessible_AddRef(t);
		return S_OK;
	}
	*p = NULL;
	return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE c_addref(IAccessible* t) { return ++((custom_acc*) t)->ref; }
static ULONG STDMETHODCALLTYPE c_release(IAccessible* t) { return --((custom_acc*) t)->ref; }
static HRESULT STDMETHODCALLTYPE c_tic(IAccessible* t, UINT* n) { *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE c_ti(IAccessible* t, UINT a, LCID b, ITypeInfo** c) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE c_ids(IAccessible* t, REFIID a, LPOLESTR* b, UINT c, LCID d, DISPID* e) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE c_inv(IAccessible* t, DISPID a, REFIID b, LCID c, WORD d, DISPPARAMS* e, VARIANT* f,
		EXCEPINFO* h, UINT* i) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE c_parent(IAccessible* t, IDispatch** p) { *p = NULL; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE c_count(IAccessible* t, LONG* n) { *n = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE c_child(IAccessible* t, VARIANT v, IDispatch** p) { *p = NULL; return E_INVALIDARG; }
static HRESULT STDMETHODCALLTYPE c_name(IAccessible* t, VARIANT v, BSTR* p) { *p = SysAllocString(L"Custom object"); return S_OK; }
static HRESULT STDMETHODCALLTYPE c_value(IAccessible* t, VARIANT v, BSTR* p) { *p = NULL; return DISP_E_MEMBERNOTFOUND; }
static HRESULT STDMETHODCALLTYPE c_role(IAccessible* t, VARIANT v, VARIANT* p) { V_VT(p) = VT_I4; V_I4(p) = ROLE_SYSTEM_GRAPHIC; return S_OK; }
static HRESULT STDMETHODCALLTYPE c_state(IAccessible* t, VARIANT v, VARIANT* p) { V_VT(p) = VT_I4; V_I4(p) = STATE_SYSTEM_READONLY; return S_OK; }
static HRESULT STDMETHODCALLTYPE c_bstr(IAccessible* t, VARIANT v, BSTR* p) { *p = NULL; return DISP_E_MEMBERNOTFOUND; }
static HRESULT STDMETHODCALLTYPE c_helptopic(IAccessible* t, BSTR* a, VARIANT v, long* b) { return DISP_E_MEMBERNOTFOUND; }
static HRESULT STDMETHODCALLTYPE c_focus(IAccessible* t, VARIANT* p) { V_VT(p) = VT_EMPTY; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE c_select(IAccessible* t, long a, VARIANT v) { return DISP_E_MEMBERNOTFOUND; }
static HRESULT STDMETHODCALLTYPE c_loc(IAccessible* t, long* a, long* b, long* c, long* d, VARIANT v)
{
	*a = 1; *b = 2; *c = 3; *d = 4;
	return S_OK;
}
static HRESULT STDMETHODCALLTYPE c_nav(IAccessible* t, long a, VARIANT b, VARIANT* c) { return DISP_E_MEMBERNOTFOUND; }
static HRESULT STDMETHODCALLTYPE c_hit(IAccessible* t, long a, long b, VARIANT* c) { V_VT(c) = VT_EMPTY; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE c_dda(IAccessible* t, VARIANT v) { return DISP_E_MEMBERNOTFOUND; }
static HRESULT STDMETHODCALLTYPE c_put(IAccessible* t, VARIANT v, BSTR b) { return DISP_E_MEMBERNOTFOUND; }
static IAccessibleVtbl custom_vtbl = { c_qi, c_addref, c_release, c_tic, c_ti, c_ids, c_inv, c_parent, c_count, c_child,
	c_name, c_value, c_bstr, c_role, c_state, c_bstr, c_helptopic, c_bstr, c_focus, c_focus, c_bstr, c_select,
	c_loc, c_nav, c_hit, c_dda, c_put, c_put };
static custom_acc custom = { &custom_vtbl, 1 };
static LRESULT last_lresult;

static LRESULT CALLBACK custom_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
	if (m == WM_GETOBJECT && (LONG) l == OBJID_CLIENT)
	{
		last_lresult = LresultFromObject(&IID_IAccessible, w, (IUnknown*) &custom);
		return last_lresult;
	}
	return DefWindowProcA(h, m, w, l);
}

/******************************** dumping ********************************/

static void wstr(char* out, int size, BSTR b)
{
	if (!b)
	{
		strcpy(out, "(null)");
		return;
	}
	WideCharToMultiByte(CP_ACP, 0, b, -1, out, size, NULL, NULL);
}

static const char* hrs(HRESULT r)
{
	static char s[4][16];
	static int k;
	k = (k + 1) & 3;
	sprintf(s[k], "%08lx", (unsigned long) r);
	return s[k];
}

static void dump(const char* what, IAccessible* a, LONG child, HWND rel)
{
	VARIANT self, v;
	BSTR b = NULL;
	char s[256];
	HRESULT r;
	LONG n = -1, x = 0, y = 0, w = 0, h = 0;
	RECT rc = { 0, 0, 0, 0 };
	IDispatch* parent = NULL;
	HWND hw = NULL;
	VariantInit(&self);
	V_VT(&self) = VT_I4;
	V_I4(&self) = child;
	if (rel)
		GetWindowRect(rel, &rc);
	r = IAccessible_get_accName(a, self, &b);
	wstr(s, sizeof(s), b);
	P("  %s[%ld] name %s '%s'", what, child, hrs(r), r == S_OK ? s : "");
	SysFreeString(b), b = NULL;
	VariantInit(&v);
	r = IAccessible_get_accRole(a, self, &v);
	P("   role %s vt %d %ld", hrs(r), V_VT(&v), V_VT(&v) == VT_I4 ? V_I4(&v) : -1);
	VariantClear(&v);
	r = IAccessible_get_accState(a, self, &v);
	P("   state %s vt %d %08lx", hrs(r), V_VT(&v), V_VT(&v) == VT_I4 ? V_I4(&v) & ~(STATE_SYSTEM_FOCUSED | STATE_SYSTEM_HOTTRACKED) : -1);
	VariantClear(&v);
	r = IAccessible_get_accValue(a, self, &b);
	wstr(s, sizeof(s), b);
	P("   value %s '%s'", hrs(r), r == S_OK ? s : "");
	SysFreeString(b), b = NULL;
	r = IAccessible_get_accDescription(a, self, &b);
	wstr(s, sizeof(s), b);
	P("   description %s '%s'", hrs(r), r == S_OK ? s : "");
	SysFreeString(b), b = NULL;
	r = IAccessible_get_accDefaultAction(a, self, &b);
	wstr(s, sizeof(s), b);
	P("   default action %s '%s'", hrs(r), r == S_OK ? s : "");
	SysFreeString(b), b = NULL;
	r = IAccessible_get_accKeyboardShortcut(a, self, &b);
	wstr(s, sizeof(s), b);
	P("   shortcut %s '%s'", hrs(r), r == S_OK ? s : "");
	SysFreeString(b), b = NULL;
	r = IAccessible_get_accHelp(a, self, &b);
	P("   help %s", hrs(r));
	SysFreeString(b), b = NULL;
	r = IAccessible_accLocation(a, &x, &y, &w, &h, self);
	P("   location %s rel %ld,%ld size %ld,%ld", hrs(r), x - rc.left, y - rc.top, w, h);
	if (child == CHILDID_SELF)
	{
		r = IAccessible_get_accChildCount(a, &n);
		P("   child count %s %ld", hrs(r), n);
		r = IAccessible_get_accParent(a, &parent);
		if (r == S_OK && parent)
		{
			IAccessible* pa = NULL;
			IDispatch_QueryInterface(parent, &IID_IAccessible, (void**) &pa);
			WindowFromAccessibleObject(pa, &hw);
			VariantInit(&v);
			if (pa)
				IAccessible_get_accRole(pa, self, &v);
			P("   parent %s window %s role %ld", hrs(r), hw == main_wnd ? "main" : hw == GetDesktopWindow() ? "desktop" :
					hw == rel ? "same" : hw ? "other" : "none", V_VT(&v) == VT_I4 ? V_I4(&v) : -1);
			if (pa)
				IAccessible_Release(pa);
			IDispatch_Release(parent);
		}
		else
			P("   parent %s %p", hrs(r), parent);
		hw = NULL;
		r = WindowFromAccessibleObject(a, &hw);
		P("   WindowFromAccessibleObject %s %s", hrs(r), hw == rel ? "same" : hw == main_wnd ? "main" : hw ? "other" : "none");
	}
}

static void std_objects(const char* name, HWND h)
{
	static const LONG ids[] = { OBJID_WINDOW, OBJID_CLIENT, OBJID_VSCROLL, OBJID_TITLEBAR, OBJID_SYSMENU };
	static const char* idn[] = { "WINDOW", "CLIENT", "VSCROLL", "TITLEBAR", "SYSMENU" };
	int i;
	for (i = 0 ; i < 5 ; i++)
	{
		IAccessible* a = NULL;
		HRESULT r = CreateStdAccessibleObject(h, ids[i], &IID_IAccessible, (void**) &a);
		char what[64];
		P(" %s %s: CreateStdAccessibleObject %s %s", name, idn[i], hrs(r), a ? "object" : "NULL");
		if (r == S_OK && a)
		{
			sprintf(what, "%s.%s", name, idn[i]);
			dump(what, a, CHILDID_SELF, h);
			IAccessible_Release(a);
		}
		if (i == 1 && strcmp(name, "main"))
			break;                        /* the controls: window and client only */
	}
}

static void t_children(void)
{
	IAccessible* a = NULL;
	VARIANT v[16];
	LONG n = 0, i;
	HRESULT r = AccessibleObjectFromWindow(main_wnd, OBJID_CLIENT, &IID_IAccessible, (void**) &a);
	P("AccessibleObjectFromWindow(main, CLIENT) %s %s", hrs(r), a ? "object" : "NULL");
	if (!a)
		return;
	for (i = 0 ; i < 16 ; i++)
		VariantInit(&v[i]);
	r = AccessibleChildren(a, 0, 16, v, &n);
	P("AccessibleChildren %s %ld", hrs(r), n);
	for (i = 0 ; i < n ; i++)
	{
		if (V_VT(&v[i]) == VT_DISPATCH && V_DISPATCH(&v[i]))
		{
			IAccessible* c = NULL;
			VARIANT self, role;
			BSTR b = NULL;
			char s[128] = "";
			VariantInit(&self);
			V_VT(&self) = VT_I4;
			V_I4(&self) = CHILDID_SELF;
			VariantInit(&role);
			IDispatch_QueryInterface(V_DISPATCH(&v[i]), &IID_IAccessible, (void**) &c);
			if (c)
			{
				IAccessible_get_accName(c, self, &b);
				wstr(s, sizeof(s), b);
				IAccessible_get_accRole(c, self, &role);
				IAccessible_Release(c);
			}
			P(" child %ld: dispatch name '%s' role %ld", i, s, V_VT(&role) == VT_I4 ? V_I4(&role) : -1);
			SysFreeString(b);
		}
		else
			P(" child %ld: vt %d %ld", i, V_VT(&v[i]), V_VT(&v[i]) == VT_I4 ? V_I4(&v[i]) : -1);
		VariantClear(&v[i]);
	}
	{
		VARIANT f;
		VariantInit(&f);
		r = IAccessible_get_accFocus(a, &f);
		P("main client focus %s vt %d", hrs(r), V_VT(&f));
		VariantClear(&f);
	}
	IAccessible_Release(a);
}

static void t_point(HWND h, const char* name)
{
	RECT rc;
	POINT pt;
	IAccessible* a = NULL;
	VARIANT c;
	HRESULT r;
	GetWindowRect(h, &rc);
	pt.x = (rc.left + rc.right) / 2;
	pt.y = (rc.top + rc.bottom) / 2;
	VariantInit(&c);
	r = AccessibleObjectFromPoint(pt, &a, &c);
	P("AccessibleObjectFromPoint(center of %s) %s %s child vt %d %ld", name, hrs(r), a ? "object" : "NULL", V_VT(&c),
			V_VT(&c) == VT_I4 ? V_I4(&c) : -1);
	if (a)
	{
		HWND hw = NULL;
		WindowFromAccessibleObject(a, &hw);
		P(" its window %s", hw == h ? "same" : hw == main_wnd ? "main" : hw ? "other" : "none");
		dump(name, a, V_VT(&c) == VT_I4 ? V_I4(&c) : CHILDID_SELF, h);
		IAccessible_Release(a);
	}
}

static void t_custom(void)
{
	IAccessible* a = NULL;
	HRESULT r = AccessibleObjectFromWindow(custom_wnd, OBJID_CLIENT, &IID_IAccessible, (void**) &a);
	P("AccessibleObjectFromWindow(custom, CLIENT) %s %s same %d lresult>0 %d", hrs(r), a ? "object" : "NULL",
			a == (IAccessible*) &custom, last_lresult > 0);
	if (a)
	{
		dump("custom", a, CHILDID_SELF, custom_wnd);
		IAccessible_Release(a);
	}
	a = NULL;
	r = AccessibleObjectFromWindow(custom_wnd, OBJID_WINDOW, &IID_IAccessible, (void**) &a);
	P("AccessibleObjectFromWindow(custom, WINDOW) %s %s", hrs(r), a ? "object" : "NULL");
	if (a)
		IAccessible_Release(a);
	{
		LRESULT l = LresultFromObject(&IID_IAccessible, 0, (IUnknown*) &custom);
		IAccessible* b = NULL;
		P("LresultFromObject >0 %d, ref %ld", l > 0, custom.ref);
		r = ObjectFromLresult(l, &IID_IAccessible, 0, (void**) &b);
		P("ObjectFromLresult %s same %d, ref %ld", hrs(r), b == (IAccessible*) &custom, custom.ref);
		if (b)
			IAccessible_Release(b);
		b = NULL;
		r = ObjectFromLresult(l, &IID_IAccessible, 0, (void**) &b);
		P("ObjectFromLresult again %s", hrs(r));
		r = ObjectFromLresult(0, &IID_IAccessible, 0, (void**) &b);
		P("ObjectFromLresult(0) %s", hrs(r));
		P("LresultFromObject(E_NOINTERFACE iid) %08lx", (unsigned long) LresultFromObject(&IID_IOleWindow, 0, (IUnknown*) &custom));
	}
}

static void t_texts(void)
{
	char s[256];
	WCHAR w[256];
	DWORD ver = 0x5555, build = 0x5555;
	UINT i, n;
	GetOleaccVersionInfo(&ver, &build);
	P("GetOleaccVersionInfo %08lx %08lx", ver, build);
	for (i = 0 ; i <= 0x42 ; i++)
	{
		n = GetRoleTextA(i, s, sizeof(s));
		P("role %02x: %u '%s' (len %u)", i, n, n ? s : "", GetRoleTextA(i, NULL, 0));
	}
	n = GetRoleTextA(ROLE_SYSTEM_PUSHBUTTON, s, 5);
	P("role pushbutton in 5: %u '%s'", n, s);
	n = GetRoleTextW(ROLE_SYSTEM_PUSHBUTTON, w, 256);
	WideCharToMultiByte(CP_ACP, 0, w, -1, s, sizeof(s), NULL, NULL);
	P("role pushbutton W: %u '%s' (len %u)", n, s, GetRoleTextW(ROLE_SYSTEM_PUSHBUTTON, NULL, 0));
	for (i = 0 ; i < 32 ; i++)
	{
		n = GetStateTextA(1u << i, s, sizeof(s));
		P("state bit %2u: %u '%s' (len %u)", i, n, n ? s : "", GetStateTextA(1u << i, NULL, 0));
	}
	n = GetStateTextA(0, s, sizeof(s));
	P("state 0: %u '%s'", n, n ? s : "");
	n = GetStateTextA(3, s, sizeof(s));
	P("state 3: %u '%s'", n, n ? s : "");
	n = GetStateTextW(STATE_SYSTEM_FOCUSABLE, w, 256);
	WideCharToMultiByte(CP_ACP, 0, w, -1, s, sizeof(s), NULL, NULL);
	P("state focusable W: %u '%s'", n, s);
}

static int child_mode(const char* arg)
{
	/* another process: the custom window's object through WM_GETOBJECT */
	HWND h = (HWND) strtoul(arg, NULL, 16);
	IAccessible* a = NULL;
	HRESULT r;
	char log[MAX_PATH], *p;
	GetModuleFileNameA(NULL, log, sizeof(log));
	p = strrchr(log, '\\');
	strcpy(p + 1, "k98acc2.log");
	g = fopen(log, "w");
	CoInitialize(NULL);
	r = AccessibleObjectFromWindow(h, OBJID_CLIENT, &IID_IAccessible, (void**) &a);
	P("other process: AccessibleObjectFromWindow(custom, CLIENT) %s %s", hrs(r), a ? "object" : "NULL");
	if (a)
	{
		VARIANT self, v;
		BSTR b = NULL;
		char s[128] = "";
		long x = 0, y = 0, w = 0, hh = 0;
		VariantInit(&self);
		V_VT(&self) = VT_I4;
		V_I4(&self) = CHILDID_SELF;
		r = IAccessible_get_accName(a, self, &b);
		wstr(s, sizeof(s), b);
		P(" name %s '%s'", hrs(r), s);
		VariantInit(&v);
		r = IAccessible_get_accRole(a, self, &v);
		P(" role %s %ld", hrs(r), V_I4(&v));
		r = IAccessible_accLocation(a, &x, &y, &w, &hh, self);
		P(" location %s %ld %ld %ld %ld", hrs(r), x, y, w, hh);
		IAccessible_Release(a);
	}
	a = NULL;
	r = AccessibleObjectFromWindow(main_wnd = (HWND) strtoul(strchr(arg, ' ') + 1, NULL, 16), OBJID_CLIENT,
			&IID_IAccessible, (void**) &a);
	P("other process: AccessibleObjectFromWindow(main, CLIENT) %s %s", hrs(r), a ? "object" : "NULL");
	if (a)
	{
		LONG n = -1;
		VARIANT self;
		BSTR b = NULL;
		char s[128] = "";
		VariantInit(&self);
		V_VT(&self) = VT_I4;
		V_I4(&self) = CHILDID_SELF;
		IAccessible_get_accName(a, self, &b);
		wstr(s, sizeof(s), b);
		IAccessible_get_accChildCount(a, &n);
		P(" name '%s' children %ld", s, n);
		IAccessible_Release(a);
	}
	CoUninitialize();
	fclose(g);
	return 0;
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show)
{
	static const struct { const char* cls; const char* text; DWORD style; const char* name; } ctl[] = {
		{ "BUTTON", "&Push me", BS_PUSHBUTTON, "push" }, { "BUTTON", "Default", BS_DEFPUSHBUTTON, "defpush" },
		{ "BUTTON", "C&heck", BS_AUTOCHECKBOX, "check" }, { "BUTTON", "Radio", BS_AUTORADIOBUTTON, "radio" },
		{ "BUTTON", "Group", BS_GROUPBOX, "group" }, { "EDIT", "edit text", ES_AUTOHSCROLL | WS_BORDER, "edit" },
		{ "STATIC", "&Label:", SS_LEFT, "static" }, { "LISTBOX", "", LBS_NOTIFY | WS_BORDER, "list" },
		{ "COMBOBOX", "", CBS_DROPDOWNLIST, "combo" }, { "SCROLLBAR", "", SBS_HORZ, "scroll" },
		{ NULL, NULL, 0, NULL } };
	WNDCLASSA wc;
	HWND c[16];
	char log[MAX_PATH], *p;
	MSG m;
	int i;
	if (cmd && *cmd)
		return child_mode(cmd);
	GetModuleFileNameA(NULL, log, sizeof(log));
	p = strrchr(log, '\\');
	strcpy(p + 1, "k98acc.log");
	g = fopen(log, "w");
	CoInitialize(NULL);
	P("k98acc: OLEACC %s", GetModuleHandleA("OLEACC.DLL") ? "loaded" : "NOT loaded");
	{
		char path[MAX_PATH] = "";
		GetModuleFileNameA(GetModuleHandleA("OLEACC.DLL"), path, sizeof(path));
		fprintf(stderr, "%s\n", path);
		CharUpperA(path);
		P("(from %s)", strstr(path, "KERNELEX") ? "the KernelEx folder" : "the system");
	}
	t_texts();
	memset(&wc, 0, sizeof(wc));
	wc.lpfnWndProc = DefWindowProcA;
	wc.hInstance = inst;
	wc.hCursor = LoadCursor(NULL, IDC_ARROW);
	wc.hbrBackground = (HBRUSH) (COLOR_BTNFACE + 1);
	wc.lpszClassName = "K98AccMain";
	RegisterClassA(&wc);
	wc.lpfnWndProc = custom_proc;
	wc.lpszClassName = "K98AccCustom";
	RegisterClassA(&wc);
	main_wnd = CreateWindowA("K98AccMain", "K98ACC main", WS_OVERLAPPEDWINDOW | WS_VSCROLL | WS_VISIBLE, 40, 40, 420, 380,
			NULL, NULL, inst, NULL);
	for (i = 0 ; ctl[i].cls ; i++)
	{
		c[i] = CreateWindowA(ctl[i].cls, ctl[i].text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | ctl[i].style, 10 + (i % 2) * 190,
				10 + (i / 2) * 50, 170, ctl[i].cls[0] == 'L' || ctl[i].cls[0] == 'C' ? 80 : 30, main_wnd, (HMENU) (100 + i),
				inst, NULL);
		if (ctl[i].cls[0] == 'L')
		{
			SendMessageA(c[i], LB_ADDSTRING, 0, (LPARAM) "first");
			SendMessageA(c[i], LB_ADDSTRING, 0, (LPARAM) "second");
			SendMessageA(c[i], LB_SETCURSEL, 1, 0);
		}
		if (ctl[i].cls[0] == 'C')
		{
			SendMessageA(c[i], CB_ADDSTRING, 0, (LPARAM) "alpha");
			SendMessageA(c[i], CB_ADDSTRING, 0, (LPARAM) "beta");
			SendMessageA(c[i], CB_SETCURSEL, 0, 0);
		}
	}
	SendMessageA(c[2], BM_SETCHECK, BST_CHECKED, 0);
	EnableWindow(c[3], FALSE);
	custom_wnd = CreateWindowA("K98AccCustom", "custom", WS_POPUP | WS_VISIBLE, 500, 40, 100, 60, NULL, NULL, inst, NULL);
	while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE))
		DispatchMessageA(&m);
	SetForegroundWindow(main_wnd);
	SetFocus(c[5]);
	std_objects("main", main_wnd);
	for (i = 0 ; ctl[i].cls ; i++)
		std_objects(ctl[i].name, c[i]);
	t_children();
	t_point(c[0], "push");
	t_point(c[7], "list");
	t_custom();
	{
		/* the same from another process */
		STARTUPINFOA si;
		PROCESS_INFORMATION pi;
		char line[MAX_PATH + 40];
		DWORD t0;
		GetModuleFileNameA(NULL, log, sizeof(log));
		sprintf(line, "\"%s\" %lx %lx", log, (unsigned long) custom_wnd, (unsigned long) main_wnd);
		memset(&si, 0, sizeof(si));
		si.cb = sizeof(si);
		if (CreateProcessA(NULL, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi))
		{
			t0 = GetTickCount();
			while (WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT && GetTickCount() - t0 < 30000)
			{
				while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE))
					DispatchMessageA(&m);
				Sleep(20);
			}
			P("other process %s", GetTickCount() - t0 < 30000 ? "done" : "TIMED OUT");
			CloseHandle(pi.hThread);
			CloseHandle(pi.hProcess);
		}
	}
	DestroyWindow(custom_wnd);
	DestroyWindow(main_wnd);
	P("k98acc: done");
	CoUninitialize();
	fclose(g);
	return 0;
}
