/*
 *  k452test - KernelEx 4.5.2 API test (GPL v2), used to compare Windows 95, 98 and ME.
 *
 *  Each check calls functions that KernelEx 4.5.2 adds or fixes, through static imports (so the program only
 *  starts when KernelEx resolves them) and checks the result. Output: k452test.log in the current directory,
 *  one "OK"/"FAIL" line per check, exit code = number of failures. Build (no SSE, Windows 4.0 subsystem):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,console:4.0 -o k452test.exe k452test.c
 *      -lshell32 -lshfolder -lgdi32 -luser32 -ladvapi32 -lkernel32
 */
#define _WIN32_WINNT 0x0501
#define WINVER 0x0501
#include <windows.h>
#include <shlobj.h>
#include <stdio.h>
#include <string.h>

static FILE* g_log;
static int g_fail, g_ok;

#define CHECK(c, ...) do { int c_ = (c); fprintf(g_log, c_ ? "  OK   " : "  FAIL "); fprintf(g_log, __VA_ARGS__); \
	fprintf(g_log, "\n"); fflush(g_log); if (c_) g_ok++; else g_fail++; } while (0)

static void section(const char* name)
{
	fprintf(g_log, "[%s]\n", name);
	fflush(g_log);
}

/* ---- kernel32 ---- */

static volatile LONG g_cs_result = -1;
static CRITICAL_SECTION g_cs;

static DWORD WINAPI try_enter_thread(LPVOID p)
{
	g_cs_result = TryEnterCriticalSection(&g_cs);
	if (g_cs_result)
		LeaveCriticalSection(&g_cs);
	return 0;
}

static void test_threads(void)
{
	HANDLE h, t;
	DWORD tid;

	section("processes and threads");
	CHECK(GetProcessId(GetCurrentProcess()) == GetCurrentProcessId(), "GetProcessId(current) = %lu, pid %lu",
			GetProcessId(GetCurrentProcess()), GetCurrentProcessId());
	h = OpenThread(THREAD_ALL_ACCESS, FALSE, GetCurrentThreadId());
	CHECK(h != NULL, "OpenThread(current thread) = %p", (void*) h);
	if (h)
		CloseHandle(h);
	CHECK(OpenThread(THREAD_ALL_ACCESS, FALSE, 0x12345678) == NULL, "OpenThread(bad id) fails");

	InitializeCriticalSection(&g_cs);
	CHECK(TryEnterCriticalSection(&g_cs), "TryEnterCriticalSection on a free section");
	CHECK(TryEnterCriticalSection(&g_cs), "TryEnterCriticalSection again by the owner (recursion)");
	t = CreateThread(NULL, 0, try_enter_thread, NULL, 0, &tid);
	WaitForSingleObject(t, 5000);
	CloseHandle(t);
	CHECK(g_cs_result == 0, "TryEnterCriticalSection from another thread fails while owned (%ld)", g_cs_result);
	LeaveCriticalSection(&g_cs);
	LeaveCriticalSection(&g_cs);
	t = CreateThread(NULL, 0, try_enter_thread, NULL, 0, &tid);
	WaitForSingleObject(t, 5000);
	CloseHandle(t);
	CHECK(g_cs_result == 1, "TryEnterCriticalSection from another thread succeeds once free (%ld)", g_cs_result);
	DeleteCriticalSection(&g_cs);
	CHECK(InitializeCriticalSectionAndSpinCount(&g_cs, 4000), "InitializeCriticalSectionAndSpinCount");
	DeleteCriticalSection(&g_cs);
}

static void test_tls(void)
{
	DWORD idx[200];
	int n = 0, i, bad = 0;

	section("TLS beyond the native slots");
	while (n < 200 && (idx[n] = TlsAlloc()) != TLS_OUT_OF_INDEXES)
		n++;
	CHECK(n >= 150, "TlsAlloc gave %d indexes (native: 80 on 98, 64 on 95)", n);
	for (i = 0 ; i < n ; i++)
		if (!TlsSetValue(idx[i], (LPVOID) (DWORD) (0x1000 + i)))
			bad++;
	for (i = 0 ; i < n ; i++)
		if (TlsGetValue(idx[i]) != (LPVOID) (DWORD) (0x1000 + i))
			bad++;
	CHECK(bad == 0, "TlsSetValue/TlsGetValue round trip on all %d (%d wrong)", n, bad);
	SetLastError(1234);
	TlsGetValue(idx[n - 1]);
	CHECK(GetLastError() == 0, "TlsGetValue clears the last error (%lu)", GetLastError());
	for (i = 0 ; i < n ; i++)
		TlsFree(idx[i]);
	CHECK(TlsGetValue(0xFFFF) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "TlsGetValue(bad) fails");
}

static void test_files(void)
{
	WCHAR name[] = L"C:\\k452_\x00e9t\x00e9.txt", name2[] = L"C:\\k452_moved.txt", buf[MAX_PATH];
	HANDLE h;
	DWORD w;
	WIN32_FILE_ATTRIBUTE_DATA fad;
	LARGE_INTEGER sz;
	WIN32_FIND_DATAW fd;

	section("files (Unicode)");
	h = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW with a non-ASCII name");
	if (h == INVALID_HANDLE_VALUE)
		return;
	WriteFile(h, "0123456789", 10, &w, NULL);
	CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == 10, "GetFileSizeEx = %lu", (DWORD) sz.QuadPart);
	CloseHandle(h);
	CHECK(GetFileAttributesW(name) != 0xFFFFFFFF, "GetFileAttributesW");
	CHECK(GetFileAttributesExW(name, GetFileExInfoStandard, &fad) && fad.nFileSizeLow == 10,
			"GetFileAttributesExW size %lu", fad.nFileSizeLow);
	CHECK(GetFileAttributesExW(L"C:\\", GetFileExInfoStandard, &fad) && (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY),
			"GetFileAttributesExW on the root");
	h = FindFirstFileExW(name, FindExInfoStandard, &fd, FindExSearchNameMatch, NULL, 0);
	CHECK(h != INVALID_HANDLE_VALUE && fd.nFileSizeLow == 10, "FindFirstFileExW");
	if (h != INVALID_HANDLE_VALUE)
		FindClose(h);
	CHECK(GetLongPathNameW(L"C:\\WINDOWS\\SYSTEM\\KERNEL32.DLL", buf, MAX_PATH) > 0, "GetLongPathNameW");
	CHECK(MoveFileExW(name, name2, MOVEFILE_REPLACE_EXISTING), "MoveFileExW");
	CHECK(CopyFileExW(name2, name, NULL, NULL, NULL, 0), "CopyFileExW");
	CHECK(DeleteFileW(name) && DeleteFileW(name2), "DeleteFileW both");
	CHECK(GetModuleFileNameW(NULL, buf, MAX_PATH) > 0 && wcsstr(buf, L".exe") != NULL || wcsstr(buf, L".EXE") != NULL,
			"GetModuleFileNameW");
}

static void test_memory(void)
{
	MEMORYSTATUSEX ms;
	void* p;

	section("memory");
	ms.dwLength = sizeof(ms);
	CHECK(GlobalMemoryStatusEx(&ms) && ms.ullTotalPhys > 0, "GlobalMemoryStatusEx (%lu MB)", (DWORD) (ms.ullTotalPhys >> 20));
	p = VirtualAllocEx(GetCurrentProcess(), NULL, 65536, MEM_COMMIT, PAGE_READWRITE);
	CHECK(p != NULL, "VirtualAllocEx on the own process");
	if (p)
	{
		((char*) p)[100] = 1;
		CHECK(VirtualFreeEx(GetCurrentProcess(), p, 0, MEM_RELEASE), "VirtualFreeEx");
	}
}

static volatile LONG g_work, g_timer, g_wait;

static DWORD WINAPI work_item(LPVOID p)
{
	InterlockedIncrement((LONG*) &g_work);
	return 0;
}

static VOID CALLBACK timer_cb(PVOID p, BOOLEAN fired)
{
	InterlockedIncrement((LONG*) &g_timer);
}

static VOID CALLBACK wait_cb(PVOID p, BOOLEAN timeout)
{
	InterlockedExchange((LONG*) &g_wait, timeout ? 2 : 1);
}

static void test_threadpool(void)
{
	HANDLE tq, t, w, ev;
	int i;

	section("thread pool and timers");
	CHECK(QueueUserWorkItem(work_item, NULL, WT_EXECUTEDEFAULT), "QueueUserWorkItem");
	for (i = 0 ; i < 50 && !g_work ; i++)
		Sleep(100);
	CHECK(g_work == 1, "work item ran");
	tq = CreateTimerQueue();
	CHECK(tq != NULL, "CreateTimerQueue");
	CHECK(CreateTimerQueueTimer(&t, tq, timer_cb, NULL, 100, 100, 0), "CreateTimerQueueTimer 100 ms, period 100 ms");
	Sleep(1050);
	CHECK(g_timer >= 5 && g_timer <= 12, "periodic timer fired %ld times in about 1 s", g_timer);
	DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE);
	ev = CreateEventA(NULL, FALSE, FALSE, NULL);
	CHECK(RegisterWaitForSingleObject(&w, ev, wait_cb, NULL, 300, WT_EXECUTEONLYONCE), "RegisterWaitForSingleObject 300 ms");
	Sleep(800);
	CHECK(g_wait == 2, "wait timed out and called back (%ld)", g_wait);
	UnregisterWaitEx(w, INVALID_HANDLE_VALUE);
	g_wait = 0;
	CHECK(RegisterWaitForSingleObject(&w, ev, wait_cb, NULL, INFINITE, WT_EXECUTEONLYONCE), "RegisterWaitForSingleObject");
	SetEvent(ev);
	for (i = 0 ; i < 30 && !g_wait ; i++)
		Sleep(100);
	CHECK(g_wait == 1, "signalled object called back (%ld)", g_wait);
	UnregisterWaitEx(w, INVALID_HANDLE_VALUE);
	CloseHandle(ev);
}

/* ---- user32 / gdi32 ---- */

static void test_windows(void)
{
	WNDCLASSW wc;
	HWND h, c;
	WCHAR txt[64];
	const WCHAR want[] = L"K\x00e9x \x0434\x0430 \x4e2d";
	SIZE sz;
	HDC dc;
	MONITORINFO mi;

	section("windows (Unicode)");
	memset(&wc, 0, sizeof(wc));
	wc.lpfnWndProc = DefWindowProcW;
	wc.hInstance = GetModuleHandleW(NULL);
	wc.lpszClassName = L"K452TestW";
	CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");
	h = CreateWindowExW(0, L"K452TestW", L"k452", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
	CHECK(h != NULL, "CreateWindowExW");
	if (!h)
		return;
	CHECK(IsWindowUnicode(h), "the window is Unicode");
	CHECK(SetWindowTextW(h, want), "SetWindowTextW");
	CHECK(GetWindowTextW(h, txt, 64) == lstrlenW(want) && !memcmp(txt, want, sizeof(want)),
			"GetWindowTextW returns what was set (%d chars)", lstrlenW(txt));
	CHECK(SendMessageW(h, WM_GETTEXTLENGTH, 0, 0) == lstrlenW(want), "WM_GETTEXTLENGTH via SendMessageW");
	c = CreateWindowExW(0, L"BUTTON", L"child", WS_CHILD, 0, 0, 10, 10, h, NULL, wc.hInstance, NULL);
	CHECK(c && GetAncestor(c, GA_ROOT) == h && GetAncestor(c, GA_PARENT) == h, "GetAncestor GA_ROOT / GA_PARENT");
	CHECK(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST) != NULL, "MonitorFromWindow");
	mi.cbSize = sizeof(mi);
	CHECK(GetMonitorInfoA(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST), &mi) && mi.rcMonitor.right > 0,
			"GetMonitorInfoA %ldx%ld", mi.rcMonitor.right, mi.rcMonitor.bottom);
	dc = GetDC(h);
	CHECK(GetTextExtentPoint32W(dc, want, lstrlenW(want), &sz) && sz.cx > 0, "GetTextExtentPoint32W %ld", sz.cx);
	ReleaseDC(h, dc);
	DestroyWindow(h);
}

/* ---- advapi32 / shell32 ---- */

static void test_registry_shell(void)
{
	HKEY k;
	WCHAR v[] = L"\x00e9t\x00e9", out[16];
	DWORD sz = sizeof(out), type;
	char path[MAX_PATH];

	section("registry and shell (Unicode)");
	CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\k452test", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL) == 0,
			"RegCreateKeyExW");
	CHECK(RegSetValueExW(k, L"v", 0, REG_SZ, (BYTE*) v, sizeof(v)) == 0, "RegSetValueExW");
	CHECK(RegQueryValueExW(k, L"v", NULL, &type, (BYTE*) out, &sz) == 0 && type == REG_SZ && !lstrcmpW(out, v),
			"RegQueryValueExW returns the value");
	RegCloseKey(k);
	RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\k452test");
	CHECK(SUCCEEDED(SHGetFolderPathA(NULL, CSIDL_APPDATA, NULL, 0, path)) && path[0], "SHGetFolderPathA(APPDATA) = %s", path);
}

int main(void)
{
	OSVERSIONINFOA vi;
	g_log = fopen("k452test.log", "w");
	vi.dwOSVersionInfoSize = sizeof(vi);
	GetVersionExA(&vi);
	fprintf(g_log, "k452test: Windows %lu.%lu build %lu, GetVersion %08lx\n", vi.dwMajorVersion, vi.dwMinorVersion,
			vi.dwBuildNumber & 0xffff, GetVersion());
	test_threads();
	test_tls();
	test_files();
	test_memory();
	test_threadpool();
	test_windows();
	test_registry_shell();
	fprintf(g_log, "\n%d passed, %d failed\n", g_ok, g_fail);
	fclose(g_log);
	return g_fail;
}
