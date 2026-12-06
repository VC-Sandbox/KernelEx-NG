/*
 *  k98api - Windows 98 API level test (GPL v2): calls the functions Windows 98 has and Windows 95 lacks, through
 *  static imports (the program only starts when every one resolves - on Windows 95 that is KernelEx's Windows 95
 *  tables), and prints what they return. Run it on Windows 98 (Microsoft's functions) and on Windows 95 with
 *  KernelEx (ours) and compare the two logs: "OK"/"FAIL" lines are checks, "VAL" lines are values to compare.
 *  Output k98api.log in the current directory; exit code = number of failures. Build (no SSE, Windows 4.0):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,console:4.0 -o k98api.exe k98api.c
 *      -lshell32 -lcomctl32 -limm32 -lrasapi32 -lgdi32 -luser32 -ladvapi32 -lkernel32
 */
#define _WIN32_WINNT 0x0500
#define WINVER 0x0500
#define _WIN32_IE 0x0500
#include <windows.h>
#include <commctrl.h>
#include <shlobj.h>
#include <shellapi.h>
#include <wincrypt.h>
#include <imm.h>
#include <dbt.h>
#include <stdio.h>
#include <string.h>

static FILE* g_log;
static int g_fail, g_ok;

#define CHECK(c, ...) do { int c_ = (c); fprintf(g_log, c_ ? "  OK   " : "  FAIL "); fprintf(g_log, __VA_ARGS__); \
	fprintf(g_log, "\n"); fflush(g_log); if (c_) g_ok++; else g_fail++; } while (0)
#define VAL(...) do { fprintf(g_log, "  VAL  "); fprintf(g_log, __VA_ARGS__); fprintf(g_log, "\n"); fflush(g_log); } while (0)

static void section(const char* name)
{
	fprintf(g_log, "[%s]\n", name);
	fflush(g_log);
}

/* functions some mingw headers leave out */
typedef struct { DWORD cbSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformID; } T_DLLVERSIONINFO;
__declspec(dllimport) HRESULT WINAPI DllGetVersion(T_DLLVERSIONINFO*);
#undef SHGetNewLinkInfo
__declspec(dllimport) BOOL WINAPI SHGetNewLinkInfo(LPCSTR, LPCSTR, LPSTR, BOOL*, UINT);
__declspec(dllimport) BOOL WINAPI SHGetPathFromIDListW(LPCITEMIDLIST, LPWSTR);
__declspec(dllimport) HRESULT WINAPI SHGetDataFromIDListW(IShellFolder*, LPCITEMIDLIST, int, PVOID, int);
__declspec(dllimport) UINT WINAPI GetWindowModuleFileNameW(HWND, LPWSTR, UINT);
__declspec(dllimport) DWORD WINAPI RasConnectionNotificationA(HANDLE, HANDLE, DWORD);
__declspec(dllimport) BOOL WINAPI ImmAssociateContextEx(HWND, HIMC, DWORD);
__declspec(dllimport) LRESULT WINAPI ImmRequestMessageA(HIMC, WPARAM, LPARAM);
__declspec(dllimport) void WINAPI InitMUILanguage(LANGID);
__declspec(dllimport) LANGID WINAPI GetMUILanguage(void);
__declspec(dllimport) HIMAGELIST WINAPI ImageList_Duplicate(HIMAGELIST);
__declspec(dllimport) BOOL WINAPI ImageList_DrawIndirect(IMAGELISTDRAWPARAMS*);

/******************************** KERNEL32 ********************************/

static int g_enum_n;
static CALID g_enum_cal;
static BOOL CALLBACK cal_proc(LPSTR s, CALID c)
{
	if (g_enum_n++ < 3)
		VAL("  EnumCalendarInfoExA: \"%s\" calendar %lu", s, (unsigned long) c);
	g_enum_cal = c;
	return TRUE;
}

static BOOL CALLBACK datefmt_proc(LPSTR s, CALID c)
{
	if (g_enum_n++ < 4)
		VAL("  EnumDateFormatsExA: \"%s\" calendar %lu", s, (unsigned long) c);
	return TRUE;
}

static void test_kernel32(void)
{
	static const CALTYPE types[] = { CAL_ICALINTVALUE, CAL_SCALNAME, CAL_SSHORTDATE, CAL_SLONGDATE, CAL_SDAYNAME1,
			CAL_SABBREVDAYNAME7, CAL_SMONTHNAME1, CAL_SABBREVMONTHNAME12, CAL_SMONTHNAME13, CAL_SYEARMONTH,
			CAL_ITWODIGITYEARMAX, CAL_IYEAROFFSETRANGE, CAL_SERASTRING };
	static const LCID lcids[] = { 0x0409, 0x0407, 0x040c };
	char buf[256];
	DWORD v;
	int i, j, n;
	void* mem;
	PVOID addrs[4];
	ULONG_PTR cnt = 4;
	ULONG gran;

	section("KERNEL32 calendars");
	for (j = 0 ; j < 3 ; j++)
		for (i = 0 ; i < (int) (sizeof(types) / sizeof(types[0])) ; i++)
		{
			n = GetCalendarInfoA(lcids[j], CAL_GREGORIAN, types[i], buf, sizeof(buf), NULL);
			VAL("GetCalendarInfoA(%04lx, 1, %02lx) = %d \"%s\" err %lu", (unsigned long) lcids[j], (unsigned long) types[i],
					n, n > 0 ? buf : "", n > 0 ? 0 : GetLastError());
		}
	n = GetCalendarInfoA(0x0409, CAL_GREGORIAN, CAL_SDAYNAME1, NULL, 0, NULL);
	CHECK(n == 7, "GetCalendarInfoA size query for \"Monday\" = %d", n);
	v = 0;
	n = GetCalendarInfoA(0x0409, CAL_GREGORIAN, CAL_ITWODIGITYEARMAX | CAL_RETURN_NUMBER, NULL, 0, &v);
	CHECK(n > 0 && v >= 2029, "GetCalendarInfoA(TWODIGITYEARMAX | RETURN_NUMBER) = %d, %lu", n, v);
	n = GetCalendarInfoA(0x0409, 3, CAL_SCALNAME, buf, sizeof(buf), NULL);
	CHECK(n == 0, "GetCalendarInfoA(Japanese era calendar on en-US) fails, err %lu", GetLastError());
	CHECK(SetCalendarInfoA(0x0409, CAL_GREGORIAN, CAL_ITWODIGITYEARMAX, "2049"), "SetCalendarInfoA(TWODIGITYEARMAX, 2049)");
	n = GetCalendarInfoA(0x0409, CAL_GREGORIAN, CAL_ITWODIGITYEARMAX, buf, sizeof(buf), NULL);
	CHECK(n > 0 && !strcmp(buf, "2049"), "  read back \"%s\"", n > 0 ? buf : "");
	SetCalendarInfoA(0x0409, CAL_GREGORIAN, CAL_ITWODIGITYEARMAX, "2029");
	CHECK(!SetCalendarInfoA(0x0409, CAL_GREGORIAN, CAL_SDAYNAME1, "x"), "SetCalendarInfoA(SDAYNAME1) refused, err %lu",
			GetLastError());
	g_enum_n = 0;
	CHECK(EnumCalendarInfoExA(cal_proc, 0x0409, ENUM_ALL_CALENDARS, CAL_SMONTHNAME1) && g_enum_n > 0,
			"EnumCalendarInfoExA(all calendars, SMONTHNAME1): %d", g_enum_n);
	g_enum_n = 0;
	CHECK(EnumDateFormatsExA(datefmt_proc, 0x0409, DATE_SHORTDATE) && g_enum_n > 0, "EnumDateFormatsExA(short): %d",
			g_enum_n);
	g_enum_n = 0;
	CHECK(EnumDateFormatsExA(datefmt_proc, 0x0409, DATE_LONGDATE) && g_enum_n > 0, "EnumDateFormatsExA(long): %d",
			g_enum_n);
	g_enum_n = 0;
	CHECK(EnumDateFormatsExA(datefmt_proc, 0x0409, DATE_YEARMONTH) && g_enum_n > 0, "EnumDateFormatsExA(year-month): %d",
			g_enum_n);

	section("KERNEL32 other");
	mem = VirtualAlloc(NULL, 65536, MEM_COMMIT, PAGE_READWRITE);
	gran = 0x5a5a;
	SetLastError(0);
	n = GetWriteWatch(0, mem, 65536, addrs, &cnt, &gran);
	VAL("GetWriteWatch(memory without MEM_WRITE_WATCH) = %d err %lu count %lu granularity %lx", n, GetLastError(),
			(unsigned long) cnt, gran);
	SetLastError(0);
	n = ResetWriteWatch(mem, 65536);
	VAL("ResetWriteWatch(memory without MEM_WRITE_WATCH) = %d err %lu", n, GetLastError());
	VirtualFree(mem, 0, MEM_RELEASE);
	SetLastError(0);
	mem = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE);
	VAL("VirtualAlloc(MEM_WRITE_WATCH) = %s err %lu", mem ? "ok" : "NULL", GetLastError());
	if (mem)
	{
		((char*) mem)[5000] = 1;
		cnt = 4;
		n = GetWriteWatch(0, mem, 65536, addrs, &cnt, &gran);
		VAL("  GetWriteWatch = %d count %lu granularity %lx first %lx", n, (unsigned long) cnt, gran,
				cnt ? (unsigned long) ((char*) addrs[0] - (char*) mem) : 0);
		VirtualFree(mem, 0, MEM_RELEASE);
	}
	{
		HANDLE f = CreateFileA("k98api.log", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
		BOOL r = RequestDeviceWakeup(f);
		VAL("RequestDeviceWakeup(file) = %d err %lu", r, r ? 0 : GetLastError());
		r = CancelDeviceWakeupRequest(f);
		VAL("CancelDeviceWakeupRequest(file) = %d err %lu", r, r ? 0 : GetLastError());
		CloseHandle(f);
	}
}

/******************************** ADVAPI32 ********************************/

static void test_advapi32(void)
{
	char name[256];
	DWORD type, sz, i;
	HCRYPTPROV prov;
	BOOL r;

	section("ADVAPI32 CryptoAPI");
	for (i = 0 ; ; i++)
	{
		sz = sizeof(name);
		if (!CryptEnumProvidersA(i, NULL, 0, &type, name, &sz))
			break;
		VAL("CryptEnumProvidersA(%lu) = \"%s\" type %lu size %lu", i, name, type, sz);
	}
	CHECK(i > 0 && GetLastError() == ERROR_NO_MORE_ITEMS, "CryptEnumProvidersA: %lu providers, end err %lu", i,
			GetLastError());
	sz = 0;
	r = CryptEnumProvidersA(0, NULL, 0, &type, NULL, &sz);
	CHECK(r && sz > 1, "CryptEnumProvidersA size query: %lu", sz);
	for (i = 0 ; ; i++)
	{
		sz = sizeof(name);
		if (!CryptEnumProviderTypesA(i, NULL, 0, &type, name, &sz))
			break;
		VAL("CryptEnumProviderTypesA(%lu) = type %lu \"%s\"", i, type, name);
	}
	CHECK(i > 0, "CryptEnumProviderTypesA: %lu types", i);
	sz = sizeof(name);
	r = CryptGetDefaultProviderA(PROV_RSA_FULL, NULL, CRYPT_MACHINE_DEFAULT, name, &sz);
	CHECK(r, "CryptGetDefaultProviderA(RSA_FULL, machine) = \"%s\"", r ? name : "");
	sz = sizeof(name);
	r = CryptGetDefaultProviderA(PROV_RSA_FULL, NULL, CRYPT_USER_DEFAULT, name, &sz);
	VAL("CryptGetDefaultProviderA(RSA_FULL, user) = %d \"%s\" err %lx", r, r ? name : "", r ? 0 : GetLastError());
	r = CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
	CHECK(r, "CryptAcquireContextA(verify context)");
	if (r)
	{
		BYTE rnd[8];
		CHECK(CryptContextAddRef(prov, NULL, 0), "CryptContextAddRef");
		CHECK(CryptReleaseContext(prov, 0), "CryptReleaseContext 1 (drops the extra reference)");
		CHECK(CryptGenRandom(prov, sizeof(rnd), rnd), "  provider still usable");
		CHECK(CryptReleaseContext(prov, 0), "CryptReleaseContext 2 (real release)");
	}
}

/******************************** USER32 ********************************/

static HWND g_main;

static void CALLBACK endmenu_timer(HWND hwnd, UINT msg, UINT_PTR id, DWORD t)
{
	KillTimer(hwnd, id);
	EndMenu();
}

static void rel_rect(const char* what, const RECT* r, const RECT* base)
{
	VAL("%s = (%ld,%ld)-(%ld,%ld)", what, r->left - base->left, r->top - base->top, r->right - base->left,
			r->bottom - base->top);
}

static void test_user32(void)
{
	TITLEBARINFO ti;
	SCROLLBARINFO si;
	MENUBARINFO mbi;
	MENUINFO mi;
	COMBOBOXINFO ci;
	RECT wr;
	HMENU bar, pop;
	HWND combo, combo2, list;
	WCHAR wname[MAX_PATH];
	SCROLLINFO sinfo;
	DEV_BROADCAST_DEVICEINTERFACE_A filt;
	HDEVNOTIFY dn;
	UINT n;
	int i;

	section("USER32 windows");
	bar = CreateMenu();
	pop = CreatePopupMenu();
	AppendMenuA(pop, MF_STRING, 101, "Item");
	AppendMenuA(bar, MF_POPUP, (UINT_PTR) pop, "File");
	AppendMenuA(bar, MF_STRING, 102, "Help");
	g_main = CreateWindowExA(0, "STATIC", "k98api", WS_OVERLAPPEDWINDOW | WS_VSCROLL | WS_HSCROLL | WS_VISIBLE,
			40, 40, 400, 300, NULL, bar, NULL, NULL);
	GetWindowRect(g_main, &wr);
	ti.cbSize = sizeof(ti);
	CHECK(GetTitleBarInfo(g_main, &ti), "GetTitleBarInfo");
	rel_rect("  rcTitleBar", &ti.rcTitleBar, &wr);
	VAL("  rgstate %lx %lx %lx %lx %lx %lx", ti.rgstate[0], ti.rgstate[1], ti.rgstate[2], ti.rgstate[3], ti.rgstate[4],
			ti.rgstate[5]);
	sinfo.cbSize = sizeof(sinfo);
	sinfo.fMask = SIF_ALL;
	sinfo.nMin = 0;
	sinfo.nMax = 99;
	sinfo.nPage = 10;
	sinfo.nPos = 45;
	SetScrollInfo(g_main, SB_VERT, &sinfo, TRUE);
	si.cbSize = sizeof(si);
	CHECK(GetScrollBarInfo(g_main, OBJID_VSCROLL, &si), "GetScrollBarInfo(OBJID_VSCROLL)");
	rel_rect("  rcScrollBar", &si.rcScrollBar, &wr);
	VAL("  dxyLineButton %d thumb %d-%d state %lx", si.dxyLineButton, si.xyThumbTop, si.xyThumbBottom, si.rgstate[0]);
	si.cbSize = sizeof(si);
	CHECK(GetScrollBarInfo(g_main, OBJID_HSCROLL, &si), "GetScrollBarInfo(OBJID_HSCROLL)");
	rel_rect("  rcScrollBar", &si.rcScrollBar, &wr);
	VAL("  dxyLineButton %d thumb %d-%d state %lx", si.dxyLineButton, si.xyThumbTop, si.xyThumbBottom, si.rgstate[0]);
	mbi.cbSize = sizeof(mbi);
	CHECK(GetMenuBarInfo(g_main, OBJID_MENU, 0, &mbi) && mbi.hMenu == bar, "GetMenuBarInfo(OBJID_MENU, bar)");
	rel_rect("  rcBar", &mbi.rcBar, &wr);
	mbi.cbSize = sizeof(mbi);
	CHECK(GetMenuBarInfo(g_main, OBJID_MENU, 2, &mbi), "GetMenuBarInfo(OBJID_MENU, item 2)");
	rel_rect("  rcBar", &mbi.rcBar, &wr);
	mbi.cbSize = sizeof(mbi);
	CHECK(GetMenuBarInfo(g_main, OBJID_SYSMENU, 0, &mbi) && mbi.hMenu, "GetMenuBarInfo(OBJID_SYSMENU)");
	rel_rect("  rcBar", &mbi.rcBar, &wr);
	n = GetWindowModuleFileNameW(g_main, wname, MAX_PATH);
	CHECK(n > 0, "GetWindowModuleFileNameW = %u", n);

	section("USER32 menus");
	mi.cbSize = sizeof(mi);
	mi.fMask = MIM_MENUDATA | MIM_STYLE | MIM_HELPID | MIM_MAXHEIGHT;
	mi.dwMenuData = 0x1234;
	mi.dwStyle = MNS_CHECKORBMP;
	mi.dwContextHelpID = 77;
	mi.cyMax = 200;
	CHECK(SetMenuInfo(pop, &mi), "SetMenuInfo");
	memset(&mi, 0, sizeof(mi));
	mi.cbSize = sizeof(mi);
	mi.fMask = MIM_MENUDATA | MIM_STYLE | MIM_HELPID | MIM_MAXHEIGHT;
	CHECK(GetMenuInfo(pop, &mi) && mi.dwMenuData == 0x1234 && mi.dwContextHelpID == 77 && mi.cyMax == 200,
			"GetMenuInfo reads back data %lx help %lu cyMax %u style %lx", (unsigned long) mi.dwMenuData,
			mi.dwContextHelpID, mi.cyMax, mi.dwStyle);
	mi.cbSize = 5;
	CHECK(!GetMenuInfo(pop, &mi), "GetMenuInfo(bad cbSize) fails");
	SetTimer(g_main, 1, 300, endmenu_timer);
	{
		DWORD t0 = GetTickCount();
		SetForegroundWindow(g_main);
		TrackPopupMenu(pop, TPM_RETURNCMD, wr.left + 50, wr.top + 50, 0, g_main, NULL);
		CHECK(GetTickCount() - t0 < 5000, "EndMenu ended TrackPopupMenu after %lu ms", GetTickCount() - t0);
	}

	section("USER32 combo and list boxes");
	combo = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN, 10, 10, 150, 120, g_main,
			(HMENU) 1, NULL, NULL);
	combo2 = CreateWindowExA(0, "COMBOBOX", "", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST, 10, 40, 150, 120, g_main,
			(HMENU) 2, NULL, NULL);
	list = CreateWindowExA(0, "LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 200, 10, 150, 100, g_main, (HMENU) 3,
			NULL, NULL);
	for (i = 0 ; i < 20 ; i++)
		SendMessageA(list, LB_ADDSTRING, 0, (LPARAM) "item");
	{
		/* probe: every ComboLBox window and how it points back to its combo box */
		HWND w = NULL;
		VAL("combo %p combo2 %p words %lx %lx", (void*) combo, (void*) combo2, GetWindowLongA(combo, 0), GetWindowLongA(combo, 4));
		while ((w = FindWindowExA(NULL, w, "ComboLBox", NULL)) != NULL)
			VAL("  ComboLBox %p parent %p owner %p hwndparent %lx id %lx words %lx %lx %lx", (void*) w, (void*) GetParent(w),
					(void*) GetWindow(w, GW_OWNER), GetWindowLongA(w, GWL_HWNDPARENT), GetWindowLongA(w, GWL_ID),
					GetWindowLongA(w, 0), GetWindowLongA(w, 4), GetWindowLongA(w, 8));
	}
	ci.cbSize = sizeof(ci);
	CHECK(GetComboBoxInfo(combo, &ci) && ci.hwndCombo == combo && ci.hwndItem && ci.hwndItem != combo && ci.hwndList,
			"GetComboBoxInfo(CBS_DROPDOWN): item %p list %p", (void*) ci.hwndItem, (void*) ci.hwndList);
	VAL("  rcItem (%ld,%ld)-(%ld,%ld) rcButton (%ld,%ld)-(%ld,%ld) state %lx", ci.rcItem.left, ci.rcItem.top,
			ci.rcItem.right, ci.rcItem.bottom, ci.rcButton.left, ci.rcButton.top, ci.rcButton.right, ci.rcButton.bottom,
			ci.stateButton);
	if (ci.hwndList)
	{
		char cls[32];
		GetClassNameA(ci.hwndList, cls, sizeof(cls));
		CHECK(!lstrcmpiA(cls, "ComboLBox"), "  hwndList class \"%s\"", cls);
	}
	ci.cbSize = sizeof(ci);
	CHECK(GetComboBoxInfo(combo2, &ci) && ci.hwndList != NULL && ci.hwndList != ci.hwndItem,
			"GetComboBoxInfo(CBS_DROPDOWNLIST): item %p list %p", (void*) ci.hwndItem, (void*) ci.hwndList);
	VAL("  rcItem (%ld,%ld)-(%ld,%ld) rcButton (%ld,%ld)-(%ld,%ld) state %lx", ci.rcItem.left, ci.rcItem.top,
			ci.rcItem.right, ci.rcItem.bottom, ci.rcButton.left, ci.rcButton.top, ci.rcButton.right, ci.rcButton.bottom,
			ci.stateButton);
	VAL("GetListBoxInfo = %lu", GetListBoxInfo(list));
	{
		HWND mc = CreateWindowExA(0, "LISTBOX", "", WS_CHILD | WS_VISIBLE | WS_BORDER | LBS_MULTICOLUMN, 200, 150, 150, 100,
				g_main, (HMENU) 4, NULL, NULL);
		for (i = 0 ; i < 30 ; i++)
			SendMessageA(mc, LB_ADDSTRING, 0, (LPARAM) "x");
		VAL("GetListBoxInfo(multicolumn, 30 items) = %lu, item height %ld", GetListBoxInfo(mc),
				(long) SendMessageA(mc, LB_GETITEMHEIGHT, 0, 0));
		DestroyWindow(mc);
	}

	section("USER32 devices");
	memset(&filt, 0, sizeof(filt));
	filt.dbcc_size = sizeof(filt);
	filt.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
	dn = RegisterDeviceNotificationA(g_main, &filt, DEVICE_NOTIFY_WINDOW_HANDLE);
	CHECK(dn != NULL, "RegisterDeviceNotificationA(window, interface) = %p err %lu", (void*) dn, dn ? 0 : GetLastError());
	if (dn)
		CHECK(UnregisterDeviceNotification(dn), "UnregisterDeviceNotification");
}

/******************************** SHELL32 ********************************/

static void test_shell32(void)
{
	T_DLLVERSIONINFO dv;
	SHQUERYRBINFO qi;
	LPITEMIDLIST pidl;
	WCHAR wpath[MAX_PATH];
	char path[MAX_PATH], link[MAX_PATH];
	WIN32_FIND_DATAW fdw;
	IShellFolder* desk;
	BOOL copy = 2;
	SHELLFLAGSTATE sfs;
	DWORD flags = 0;
	HRESULT hr;

	section("SHELL32");
	dv.cbSize = sizeof(dv);
	hr = DllGetVersion(&dv);
	CHECK(hr == S_OK, "DllGetVersion = %lu.%lu.%lu platform %lu", dv.dwMajorVersion, dv.dwMinorVersion,
			dv.dwBuildNumber, dv.dwPlatformID);
	hr = SHGetSpecialFolderLocation(NULL, CSIDL_WINDOWS, &pidl);
	if (FAILED(hr))
		hr = SHGetSpecialFolderLocation(NULL, CSIDL_FONTS, &pidl);
	CHECK(SUCCEEDED(hr), "SHGetSpecialFolderLocation");
	if (SUCCEEDED(hr))
	{
		BOOL r = SHGetPathFromIDListW(pidl, wpath);
		WideCharToMultiByte(CP_ACP, 0, wpath, -1, path, sizeof(path), NULL, NULL);
		CHECK(r && path[1] == ':', "SHGetPathFromIDListW = \"%s\"", path);
		if (SUCCEEDED(SHGetDesktopFolder(&desk)))
		{
			/* the folder's parent and the last item of its ID list */
			BYTE parent[1024];
			LPITEMIDLIST last = pidl, it = pidl;
			IShellFolder* pf = NULL;
			while (it->mkid.cb)
			{
				last = it;
				it = (LPITEMIDLIST) ((BYTE*) it + it->mkid.cb);
			}
			memcpy(parent, pidl, (BYTE*) last - (BYTE*) pidl);
			*(USHORT*) (parent + ((BYTE*) last - (BYTE*) pidl)) = 0;
			if (SUCCEEDED(desk->lpVtbl->BindToObject(desk, (LPITEMIDLIST) parent, NULL, &IID_IShellFolder, (void**) &pf)))
			{
				hr = SHGetDataFromIDListW(pf, last, SHGDFIL_FINDDATA, &fdw, sizeof(fdw));
				pf->lpVtbl->Release(pf);
			}
			else
				hr = E_FAIL;
			if (SUCCEEDED(hr))
			{
				WideCharToMultiByte(CP_ACP, 0, fdw.cFileName, -1, path, sizeof(path), NULL, NULL);
				CHECK(!lstrcmpiA(path, "FONTS"), "SHGetDataFromIDListW(FINDDATA) name \"%s\"", path);
			}
			VAL("SHGetDataFromIDListW(desktop, folder, FINDDATA) = %lx attr %lx", (unsigned long) hr,
					SUCCEEDED(hr) ? fdw.dwFileAttributes : 0);
			desk->lpVtbl->Release(desk);
		}
	}
	GetWindowsDirectoryA(path, sizeof(path));
	lstrcatA(path, "\\NOTEPAD.EXE");
	link[0] = 0;
	CHECK(SHGetNewLinkInfo(path, "C:\\", link, &copy, 0) && link[0], "SHGetNewLinkInfo(notepad) = \"%s\" mustcopy %d",
			link, copy);
	qi.cbSize = sizeof(qi);
	hr = SHQueryRecycleBinA("C:\\", &qi);
	CHECK(hr == S_OK, "SHQueryRecycleBinA(C:\\) = %lx: %ld items, %ld bytes", (unsigned long) hr, (long) qi.i64NumItems,
			(long) qi.i64Size);
	{
		/* recycle one file, count, empty the bin, count again */
		SHFILEOPSTRUCTA op;
		HANDLE f = CreateFileA("C:\\K98RB.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
		DWORD w;
		LONG before;
		WriteFile(f, "recycle me", 10, &w, NULL);
		CloseHandle(f);
		memset(&op, 0, sizeof(op));
		op.wFunc = FO_DELETE;
		op.pFrom = "C:\\K98RB.TXT\0";
		op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT;
		CHECK(SHFileOperationA(&op) == 0 && GetFileAttributesA("C:\\K98RB.TXT") == 0xFFFFFFFF, "file recycled");
		qi.cbSize = sizeof(qi);
		SHQueryRecycleBinA("C:\\", &qi);
		before = (LONG) qi.i64NumItems;
		CHECK(before > 0, "SHQueryRecycleBinA after recycling: %ld items", before);
		hr = SHEmptyRecycleBinA(NULL, "C:\\", SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
		qi.cbSize = sizeof(qi);
		SHQueryRecycleBinA("C:\\", &qi);
		CHECK(hr == S_OK && qi.i64NumItems == 0, "SHEmptyRecycleBinA(C:\\, no UI) = %lx: %ld items left (of %ld)",
				(unsigned long) hr, (long) qi.i64NumItems, before);
		/* the bin still works afterwards */
		f = CreateFileA("C:\\K98RB.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
		WriteFile(f, "recycle me", 10, &w, NULL);
		CloseHandle(f);
		CHECK(SHFileOperationA(&op) == 0 && GetFileAttributesA("C:\\K98RB.TXT") == 0xFFFFFFFF, "file recycled again");
		qi.cbSize = sizeof(qi);
		SHQueryRecycleBinA("C:\\", &qi);
		CHECK(qi.i64NumItems == 1, "  Recycle Bin holds it: %ld items", (long) qi.i64NumItems);
		hr = SHEmptyRecycleBinA(NULL, "C:\\", SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
		qi.cbSize = sizeof(qi);
		SHQueryRecycleBinA("C:\\", &qi);
		CHECK(hr == S_OK && qi.i64NumItems == 0, "  emptied again: %ld items", (long) qi.i64NumItems);
	}
	memset(&sfs, 0, sizeof(sfs));
	SHGetSettings(&sfs, 0x1 | 0x2 | 0x20 | 0x8000);
	{
		HKEY k;
		BYTE st[64];
		DWORD sz = sizeof(st), type, i;
		if (!RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer", 0, KEY_READ, &k))
		{
			if (!RegQueryValueExA(k, "ShellState", NULL, &type, st, &sz))
				for (i = 0 ; i < sz ; i += 4)
					VAL("  ShellState +%02lx = %08lx", i, *(DWORD*) (st + i));
			RegCloseKey(k);
		}
	}
	memcpy(&flags, &sfs, sizeof(flags));
	VAL("SHGetSettings(all objects, extensions, sys files, no confirm) = %lx", flags);
}

/******************************** COMCTL32 / IMM32 / RAS ********************************/

static void test_comctl32(void)
{
	HIMAGELIST il, dup;
	HBITMAP bm;
	HDC dc, mem;
	IMAGELISTDRAWPARAMS p;
	int min, max;
	HANDLE ev;
	DWORD r;
	HIMC himc;

	section("COMCTL32");
	InitCommonControls();
	CHECK(InitializeFlatSB(g_main), "InitializeFlatSB");
	FlatSB_SetScrollRange(g_main, SB_VERT, 0, 50, FALSE);
	CHECK(FlatSB_GetScrollRange(g_main, SB_VERT, &min, &max) && min == 0 && max == 50, "FlatSB range %d-%d", min, max);
	FlatSB_SetScrollPos(g_main, SB_VERT, 7, FALSE);
	CHECK(FlatSB_GetScrollPos(g_main, SB_VERT) == 7, "FlatSB_GetScrollPos = %d", FlatSB_GetScrollPos(g_main, SB_VERT));
	CHECK(UninitializeFlatSB(g_main) == S_OK, "UninitializeFlatSB");
	InitMUILanguage(0x0407);
	CHECK(GetMUILanguage() == 0x0407, "GetMUILanguage after InitMUILanguage(0407) = %04x", GetMUILanguage());

	il = ImageList_Create(16, 16, ILC_COLOR8 | ILC_MASK, 4, 4);
	dc = GetDC(NULL);
	bm = CreateCompatibleBitmap(dc, 48, 16);
	ImageList_AddMasked(il, bm, RGB(255, 0, 255));
	dup = ImageList_Duplicate(il);
	CHECK(dup && ImageList_GetImageCount(dup) == ImageList_GetImageCount(il), "ImageList_Duplicate: %d images (of %d)",
			dup ? ImageList_GetImageCount(dup) : -1, ImageList_GetImageCount(il));
	mem = CreateCompatibleDC(dc);
	SelectObject(mem, CreateCompatibleBitmap(dc, 32, 32));
	memset(&p, 0, sizeof(p));
	p.cbSize = IMAGELISTDRAWPARAMS_V3_SIZE;
	p.himl = il;
	p.i = 1;
	p.hdcDst = mem;
	p.x = p.y = 4;
	p.rgbBk = CLR_NONE;
	p.fStyle = ILD_NORMAL;
	CHECK(ImageList_DrawIndirect(&p), "ImageList_DrawIndirect");
	ReleaseDC(NULL, dc);

	section("IMM32 / RASAPI32");
	{
		HMODULE imm = GetModuleHandleA("IMM32.DLL"), ras = GetModuleHandleA("RASAPI32.DLL");
		VAL("IMM32 %p: ImmGetContext import %p export %p, ImmReleaseContext import %p export %p, ImmAssociateContextEx %p",
				(void*) imm, (void*) ImmGetContext, (void*) GetProcAddress(imm, "ImmGetContext"), (void*) ImmReleaseContext,
				(void*) GetProcAddress(imm, "ImmReleaseContext"), (void*) ImmAssociateContextEx);
		VAL("RASAPI32 %p: RasConnectionNotificationA import %p", (void*) ras, (void*) RasConnectionNotificationA);
	}
	VAL("calling ImmGetContext");
	himc = ImmGetContext(g_main);
	VAL("ImmGetContext = %p", (void*) himc);
	VAL("ImmAssociateContextEx = %d", ImmAssociateContextEx(g_main, himc, 0));
	VAL("ImmAssociateContextEx(IACE_DEFAULT) = %d", ImmAssociateContextEx(g_main, NULL, IACE_DEFAULT));
	VAL("ImmDisableIME(0) = %d", ImmDisableIME(0));
	VAL("ImmRequestMessageA = %ld", (long) ImmRequestMessageA(himc, 1, 0));
	if (himc)
		ImmReleaseContext(g_main, himc);
	VAL("ImmGetImeMenuItemsA = %lu", ImmGetImeMenuItemsA(NULL, 0, 0, NULL, NULL, 0));
	ev = CreateEventA(NULL, FALSE, FALSE, NULL);
	r = RasConnectionNotificationA(INVALID_HANDLE_VALUE, ev, 1);
	VAL("RasConnectionNotificationA(all, connect) = %lu", r);
}

int main(int argc, char** argv)
{
	g_log = fopen("k98api.log", "w");
	if (!g_log)
		return 99;
	{
		OSVERSIONINFOA vi;
		vi.dwOSVersionInfoSize = sizeof(vi);
		GetVersionExA(&vi);
		fprintf(g_log, "k98api on Windows %lu.%lu.%lu \"%s\"\n", vi.dwMajorVersion, vi.dwMinorVersion,
				vi.dwBuildNumber & 0xffff, vi.szCSDVersion);
	}
	test_kernel32();
	test_advapi32();
	test_user32();
	test_shell32();
	test_comctl32();
	fprintf(g_log, "RESULT %d ok, %d failed\n", g_ok, g_fail);
	fclose(g_log);
	if (g_main)
		DestroyWindow(g_main);
	return g_fail;
}
