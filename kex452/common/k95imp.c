/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  kexbases.dll and kexbasen.dll call a few functions that Windows 98 added to KERNEL32 and USER32. Windows 95
 *  (KERNEL32/USER32 4.00.950-1111) does not export them, so with static imports the loader refuses both DLLs
 *  (LoadLibrary error 31; found with tools on the 95 system DLLs and in the VM). This file defines those imports
 *  itself - the function symbol (_Name@N, used where an API table takes the address) and the import pointer
 *  (__imp__Name@N, used by calls) - so the import libraries are not used for them. Each one binds to the real
 *  function on first use; on Windows 98/ME that is always found and nothing changes. On Windows 95 a fallback
 *  runs: a 95 implementation where one is simple and safe, otherwise a clean failure with
 *  ERROR_CALL_NOT_IMPLEMENTED, as on a system without the feature.
 *
 *  Windows 95 fallbacks:
 *    GetFileAttributesExA  FindFirstFileA (GetFileAttributesA for roots)    implemented
 *    GetLongPathNameA      FindFirstFileA per path component                implemented
 *    GetAncestor           GetParent / GetWindowLong(GWL_STYLE) walk         implemented
 *    RealGetWindowClass    GetClassNameA                                    implemented
 *    MsgWaitForMultipleObjectsEx  MsgWaitForMultipleObjects (not alertable) implemented
 *    K32_RtlNtStatusToDosError    common NTSTATUS codes, else 317           implemented
 *    IsDebuggerPresent     PDB+54h debuggee context, as Windows 98 reads it  implemented
 *    InterlockedCompareExchange, InterlockedExchangeAdd  lock cmpxchg / xadd implemented
 *    CreateWaitableTimerA, OpenWaitableTimerA, SetWaitableTimer, CancelWaitableTimer
 *                          an event + a per-process timer thread           implemented
 *    CreateFiber           fail: Windows 95 keeps its per-thread selector list at TIB+10h, where programs
 *                          expect the current fiber (GetCurrentFiber) - fibers cannot work there
 *    GetAltTabInfo, SetWinEventHook, UnhookWinEvent                         fail (not on 95)
 *  For programs (only through the Windows 95 API tables, see tools/k95gen.py): the monitor API for the one
 *  display, SendInput, TrackMouseEvent (COMCTL32), GetCursorInfo, GetWindowInfo, GetGUIThreadInfo, FlashWindowEx,
 *  AnimateWindow, InSendMessageEx, RealChildWindowFromPoint, GetWindowModuleFileNameA, NotifyWinEvent,
 *  BroadcastSystemMessageA, EnumDisplayDevicesA, EnumDisplaySettingsExA, ChangeDisplaySettingsExA,
 *  SetThreadExecutionState, IsSystemResumeAutomatic, GetDevicePowerState, RequestWakeupLatency, CancelIo,
 *  GetCPInfoExA.
 */

#include <windows.h>
#include <string.h>

static FARPROC k95_bind(const char* dll, const char* name)
{
	HMODULE h = GetModuleHandleA(dll);
	return h ? GetProcAddress(h, name) : NULL;
}

/* K95IMP(ret, name, N, params, args): defines k95_name (symbol _name@N), its import pointer, and the binding;
 * the body after the macro is the Windows 95 fallback. */
#define K95IMP(dll, ret, name, N, params, args) \
	static ret WINAPI k95_fb_##name params; \
	ret WINAPI k95_##name params __asm__("_" #name "@" #N); \
	void* k95_imp_##name __asm__("__imp__" #name "@" #N) = (void*) k95_##name; \
	ret WINAPI k95_##name params \
	{ \
		static FARPROC real; \
		static BOOL tried; \
		if (!tried) { real = k95_bind(dll, #name); tried = TRUE; } \
		if (real) return ((ret (WINAPI*) params) real) args; \
		return k95_fb_##name args; \
	} \
	static ret WINAPI k95_fb_##name params

static void not_implemented(void)
{
	SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
}

/******************************** KERNEL32 ********************************/

K95IMP("KERNEL32", LPVOID, CreateFiber, 12,
		(DWORD dwStackSize, LPFIBER_START_ROUTINE lpStartAddress, LPVOID lpParameter),
		(dwStackSize, lpStartAddress, lpParameter))
{
	not_implemented();
	return NULL;
}

K95IMP("KERNEL32", BOOL, GetFileAttributesExA, 12,
		(LPCSTR lpFileName, GET_FILEEX_INFO_LEVELS fInfoLevelId, LPVOID lpFileInformation),
		(lpFileName, fInfoLevelId, lpFileInformation))
{
	WIN32_FILE_ATTRIBUTE_DATA* fad = (WIN32_FILE_ATTRIBUTE_DATA*) lpFileInformation;
	WIN32_FIND_DATAA fd;
	HANDLE h;
	DWORD attr;

	if (fInfoLevelId != GetFileExInfoStandard || !lpFileInformation || !lpFileName)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (strpbrk(lpFileName, "*?"))
	{
		SetLastError(ERROR_INVALID_NAME);
		return FALSE;
	}
	/* existence and attributes first: FindFirstFile cannot see roots like C:\ */
	attr = GetFileAttributesA(lpFileName);
	if (attr == 0xFFFFFFFF)
		return FALSE;
	memset(fad, 0, sizeof(*fad));
	fad->dwFileAttributes = attr;
	h = FindFirstFileA(lpFileName, &fd);
	if (h != INVALID_HANDLE_VALUE)
	{
		FindClose(h);
		fad->dwFileAttributes = fd.dwFileAttributes;
		fad->ftCreationTime = fd.ftCreationTime;
		fad->ftLastAccessTime = fd.ftLastAccessTime;
		fad->ftLastWriteTime = fd.ftLastWriteTime;
		fad->nFileSizeHigh = fd.nFileSizeHigh;
		fad->nFileSizeLow = fd.nFileSizeLow;
	}
	SetLastError(NO_ERROR);
	return TRUE;
}

/* length of the root part that is kept as given: "X:\", "X:", "\\server\share\" or "\" */
static int path_root_len(const char* p)
{
	if (p[0] && p[1] == ':')
		return (p[2] == '\\' || p[2] == '/') ? 3 : 2;
	if ((p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/'))
	{
		int n = 2, seps = 0;
		while (p[n] && seps < 2)
		{
			if (p[n] == '\\' || p[n] == '/')
				seps++;
			n++;
		}
		return n;
	}
	if (p[0] == '\\' || p[0] == '/')
		return 1;
	return 0;
}

K95IMP("KERNEL32", DWORD, GetLongPathNameA, 12,
		(LPCSTR lpszShortPath, LPSTR lpszLongPath, DWORD cchBuffer),
		(lpszShortPath, lpszLongPath, cchBuffer))
{
	char out[MAX_PATH * 2];
	const char* in;
	int len, root;

	if (!lpszShortPath)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	if (GetFileAttributesA(lpszShortPath) == 0xFFFFFFFF)
		return 0; /* last error from GetFileAttributes */
	if (lstrlenA(lpszShortPath) >= MAX_PATH)
	{
		SetLastError(ERROR_FILENAME_EXCED_RANGE);
		return 0;
	}
	root = path_root_len(lpszShortPath);
	memcpy(out, lpszShortPath, root);
	len = root;
	in = lpszShortPath + root;
	while (*in)
	{
		const char* end = in;
		int clen;
		while (*end && *end != '\\' && *end != '/')
			end++;
		clen = (int) (end - in);
		if (clen && !(clen == 1 && in[0] == '.') && !(clen == 2 && in[0] == '.' && in[1] == '.'))
		{
			WIN32_FIND_DATAA fd;
			HANDLE h;
			memcpy(out + len, in, clen);
			out[len + clen] = 0;
			h = FindFirstFileA(out, &fd);
			if (h != INVALID_HANDLE_VALUE)
			{
				int flen = lstrlenA(fd.cFileName);
				FindClose(h);
				if (len + flen >= (int) sizeof(out) - 2)
				{
					SetLastError(ERROR_FILENAME_EXCED_RANGE);
					return 0;
				}
				memcpy(out + len, fd.cFileName, flen);
				clen = flen;
			}
		}
		else
			memcpy(out + len, in, clen);
		len += clen;
		if (*end)
			out[len++] = *end++;
		in = end;
	}
	out[len] = 0;
	if ((DWORD) len >= cchBuffer || !lpszLongPath)
		return len + 1;
	memcpy(lpszLongPath, out, len + 1);
	SetLastError(NO_ERROR);
	return len;
}

K95IMP("KERNEL32", DWORD, K32_RtlNtStatusToDosError, 4, (DWORD status), (status))
{
	switch (status)
	{
	case 0x00000000: return NO_ERROR;
	case 0xC0000002: return ERROR_INVALID_FUNCTION;       /* STATUS_NOT_IMPLEMENTED */
	case 0xC0000008: return ERROR_INVALID_HANDLE;
	case 0xC000000D: return ERROR_INVALID_PARAMETER;
	case 0xC0000017: return ERROR_NOT_ENOUGH_MEMORY;      /* STATUS_NO_MEMORY */
	case 0xC0000022: return ERROR_ACCESS_DENIED;
	case 0xC0000023: return ERROR_INSUFFICIENT_BUFFER;    /* STATUS_BUFFER_TOO_SMALL */
	case 0xC0000034: return ERROR_FILE_NOT_FOUND;         /* STATUS_OBJECT_NAME_NOT_FOUND */
	case 0xC00000BB: return ERROR_NOT_SUPPORTED;
	default: return ERROR_MR_MID_NOT_FOUND;
	}
}

/* Windows 98 returns whether the process has a debuggee context (PDB+54h); 95 keeps the same field there - both
 * KERNEL32s test it with identical code (proven in private/w95re notes) */
K95IMP("KERNEL32", BOOL, IsDebuggerPresent, 0, (void), ())
{
	BYTE* pdb;
	__asm__ volatile ("movl %%fs:0x30, %0" : "=r" (pdb));
	return *(DWORD*) (pdb + 0x54) != 0;
}

K95IMP("KERNEL32", LONG, InterlockedCompareExchange, 12,
		(LONG volatile* Destination, LONG Exchange, LONG Comperand), (Destination, Exchange, Comperand))
{
	return __sync_val_compare_and_swap(Destination, Comperand, Exchange);
}

K95IMP("KERNEL32", LONG, InterlockedExchangeAdd, 8, (LONG volatile* Addend, LONG Value), (Addend, Value))
{
	return __sync_fetch_and_add(Addend, Value);
}

/* Waitable timers (Windows 98 KERNEL32; Windows 95 has none). On 95 a timer is an event - so every wait function
 * takes it - and a per-process timer thread signals it at the due time, repeats periodic timers and queues the
 * completion routine as an APC to the thread that set the timer (as Windows 98 does). Timer state lives in KernelEx's
 * process storage: this DLL's data is shared by all processes. A timer handle that is closed and reused for another
 * object while still set would be signalled once more - Win32 gives no notice of CloseHandle. */
typedef struct k95_timer
{
	struct k95_timer* next;
	HANDLE ev;
	ULONGLONG due;             /* UTC, 100 ns units */
	LONG period;               /* ms, 0 = once */
	PTIMERAPCROUTINE apc;
	LPVOID apc_arg;
	HANDLE apc_thread;
	BOOL active;
} k95_timer;

typedef struct
{
	CRITICAL_SECTION cs;
	HANDLE wake;
	HANDLE thread;
	k95_timer* list;
} k95_timers;

typedef struct
{
	PTIMERAPCROUTINE apc;
	LPVOID arg;
	ULONGLONG when;
} k95_timer_apc_call;

static int k95_timers_index = -1;

static ULONGLONG k95_utc_now(void)
{
	FILETIME ft;
	GetSystemTimeAsFileTime(&ft);
	return ((ULONGLONG) ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

static void CALLBACK k95_timer_apc(ULONG_PTR p)
{
	k95_timer_apc_call* c = (k95_timer_apc_call*) p;
	c->apc(c->arg, (DWORD) c->when, (DWORD) (c->when >> 32));
	HeapFree(GetProcessHeap(), 0, c);
}

static DWORD WINAPI k95_timer_thread(LPVOID param)
{
	k95_timers* ts = (k95_timers*) param;
	for (;;)
	{
		DWORD wait = INFINITE;
		ULONGLONG now = k95_utc_now();
		k95_timer* t;
		EnterCriticalSection(&ts->cs);
		for (t = ts->list ; t ; t = t->next)
		{
			if (!t->active)
				continue;
			if (t->due <= now)
			{
				SetEvent(t->ev);
				if (t->apc && t->apc_thread)
				{
					k95_timer_apc_call* c = (k95_timer_apc_call*) HeapAlloc(GetProcessHeap(), 0, sizeof(*c));
					if (c)
					{
						c->apc = t->apc;
						c->arg = t->apc_arg;
						c->when = t->due;
						if (!QueueUserAPC(k95_timer_apc, t->apc_thread, (ULONG_PTR) c))
							HeapFree(GetProcessHeap(), 0, c);
					}
				}
				if (t->period > 0)
				{
					while (t->due <= now)
						t->due += (ULONGLONG) t->period * 10000;
				}
				else
					t->active = FALSE;
			}
			if (t->active)
			{
				ULONGLONG ms = (t->due - now + 9999) / 10000;
				if (ms < wait)
					wait = (DWORD) ms;
			}
		}
		LeaveCriticalSection(&ts->cs);
		WaitForSingleObject(ts->wake, wait);
	}
	return 0;
}

#include "kexcoresdk.h"

static k95_timers* k95_get_timers(BOOL create)
{
	k95_timers* ts;
	if (k95_timers_index < 0)
	{
		int i = kexPsAllocIndex();
		if (i < 0)
			return NULL;
		InterlockedCompareExchange((LONG*) &k95_timers_index, i, -1);
	}
	ts = (k95_timers*) kexPsGetValue(k95_timers_index);
	if (ts || !create)
		return ts;
	ts = (k95_timers*) HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*ts));
	if (!ts)
		return NULL;
	InitializeCriticalSection(&ts->cs);
	ts->wake = CreateEventA(NULL, FALSE, FALSE, NULL);
	if (!ts->wake)
	{
		DeleteCriticalSection(&ts->cs);
		HeapFree(GetProcessHeap(), 0, ts);
		return NULL;
	}
	kexPsSetValue(k95_timers_index, ts);
	return ts;
}

K95IMP("KERNEL32", HANDLE, CreateWaitableTimerA, 12,
		(LPSECURITY_ATTRIBUTES lpTimerAttributes, BOOL bManualReset, LPCSTR lpTimerName),
		(lpTimerAttributes, bManualReset, lpTimerName))
{
	/* a manual-reset timer stays signalled like a manual-reset event; a synchronization timer releases one waiter */
	return CreateEventA(lpTimerAttributes, bManualReset, FALSE, lpTimerName);
}

K95IMP("KERNEL32", HANDLE, OpenWaitableTimerA, 12,
		(DWORD dwDesiredAccess, BOOL bInheritHandle, LPCSTR lpTimerName),
		(dwDesiredAccess, bInheritHandle, lpTimerName))
{
	/* TIMER_* access bits are the EVENT_* ones */
	return OpenEventA(dwDesiredAccess, bInheritHandle, lpTimerName);
}

K95IMP("KERNEL32", BOOL, SetWaitableTimer, 24,
		(HANDLE hTimer, const LARGE_INTEGER* pDueTime, LONG lPeriod, PTIMERAPCROUTINE pfnCompletionRoutine,
		 LPVOID lpArgToCompletionRoutine, BOOL fResume),
		(hTimer, pDueTime, lPeriod, pfnCompletionRoutine, lpArgToCompletionRoutine, fResume))
{
	k95_timers* ts;
	k95_timer* t;
	ULONGLONG due;

	if (!pDueTime || lPeriod < 0 || !ResetEvent(hTimer)) /* setting a timer clears its signalled state */
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	ts = k95_get_timers(TRUE);
	if (!ts)
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return FALSE;
	}
	due = pDueTime->QuadPart < 0 ? k95_utc_now() + (ULONGLONG) -pDueTime->QuadPart : (ULONGLONG) pDueTime->QuadPart;

	EnterCriticalSection(&ts->cs);
	for (t = ts->list ; t && t->ev != hTimer ; t = t->next);
	if (!t)
	{
		t = (k95_timer*) HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*t));
		if (!t)
		{
			LeaveCriticalSection(&ts->cs);
			SetLastError(ERROR_NOT_ENOUGH_MEMORY);
			return FALSE;
		}
		t->ev = hTimer;
		t->next = ts->list;
		ts->list = t;
	}
	if (t->apc_thread)
		CloseHandle(t->apc_thread);
	t->apc_thread = NULL;
	if (pfnCompletionRoutine)
		DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &t->apc_thread, 0, FALSE,
				DUPLICATE_SAME_ACCESS);
	t->due = due;
	t->period = lPeriod;
	t->apc = pfnCompletionRoutine;
	t->apc_arg = lpArgToCompletionRoutine;
	t->active = TRUE;
	if (!ts->thread)
	{
		DWORD tid;
		ts->thread = CreateThread(NULL, 0, k95_timer_thread, ts, 0, &tid);
	}
	LeaveCriticalSection(&ts->cs);
	SetEvent(ts->wake);
	if (!ts->thread)
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return FALSE;
	}
	SetLastError(fResume ? ERROR_NOT_SUPPORTED : NO_ERROR); /* no resume from suspend, as on Windows 98 */
	return TRUE;
}

K95IMP("KERNEL32", BOOL, CancelWaitableTimer, 4, (HANDLE hTimer), (hTimer))
{
	k95_timers* ts = k95_get_timers(FALSE);
	k95_timer* t;
	if (ts)
	{
		EnterCriticalSection(&ts->cs);
		for (t = ts->list ; t ; t = t->next)
			if (t->ev == hTimer)
				t->active = FALSE;
		LeaveCriticalSection(&ts->cs);
	}
	return TRUE;
}


/* ---- power: Windows 95 cannot report or request these; the answers of a system without those features ---- */
K95IMP("KERNEL32", EXECUTION_STATE, SetThreadExecutionState, 4, (EXECUTION_STATE esFlags), (esFlags))
{
	return ES_CONTINUOUS; /* "previous state"; non-zero = success */
}

K95IMP("KERNEL32", BOOL, IsSystemResumeAutomatic, 0, (void), ())
{
	return FALSE;
}

K95IMP("KERNEL32", BOOL, GetDevicePowerState, 8, (HANDLE hDevice, BOOL* pfOn), (hDevice, pfOn))
{
	if (!pfOn)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	*pfOn = TRUE;
	return TRUE;
}

K95IMP("KERNEL32", BOOL, RequestWakeupLatency, 4, (LATENCY_TIME latency), (latency))
{
	return TRUE;
}

/* no overlapped file I/O on 95, so there is nothing pending to cancel */
K95IMP("KERNEL32", BOOL, CancelIo, 4, (HANDLE hFile), (hFile))
{
	return TRUE;
}

K95IMP("KERNEL32", BOOL, GetCPInfoExA, 12, (UINT CodePage, DWORD dwFlags, LPCPINFOEXA lpCPInfoEx),
		(CodePage, dwFlags, lpCPInfoEx))
{
	CPINFO ci;
	if (!lpCPInfoEx || dwFlags)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (CodePage == CP_ACP)
		CodePage = GetACP();
	else if (CodePage == CP_OEMCP)
		CodePage = GetOEMCP();
	if (!GetCPInfo(CodePage, &ci))
		return FALSE;
	lpCPInfoEx->MaxCharSize = ci.MaxCharSize;
	memcpy(lpCPInfoEx->DefaultChar, ci.DefaultChar, sizeof(ci.DefaultChar));
	memcpy(lpCPInfoEx->LeadByte, ci.LeadByte, sizeof(ci.LeadByte));
	lpCPInfoEx->UnicodeDefaultChar = L'?';
	lpCPInfoEx->CodePage = CodePage;
	wsprintfA(lpCPInfoEx->CodePageName, "%u", CodePage);
	return TRUE;
}

/********************************* USER32 *********************************/
/* ---- monitors: Windows 95 has one display; the same answers multimon.h gives programs on such a system ---- */
#define K95_PRIMARY_MONITOR ((HMONITOR) 0x12340042)

static BOOL k95_on_screen(LONG x, LONG y)
{
	return x >= 0 && y >= 0 && x < GetSystemMetrics(SM_CXSCREEN) && y < GetSystemMetrics(SM_CYSCREEN);
}

K95IMP("USER32", HMONITOR, MonitorFromPoint, 12, (POINT pt, DWORD dwFlags), (pt, dwFlags))
{
	if ((dwFlags & (MONITOR_DEFAULTTOPRIMARY | MONITOR_DEFAULTTONEAREST)) || k95_on_screen(pt.x, pt.y))
		return K95_PRIMARY_MONITOR;
	return NULL;
}

K95IMP("USER32", HMONITOR, MonitorFromRect, 8, (LPCRECT lprc, DWORD dwFlags), (lprc, dwFlags))
{
	if ((dwFlags & (MONITOR_DEFAULTTOPRIMARY | MONITOR_DEFAULTTONEAREST)) || (lprc &&
			lprc->right > 0 && lprc->bottom > 0 && lprc->left < GetSystemMetrics(SM_CXSCREEN) &&
			lprc->top < GetSystemMetrics(SM_CYSCREEN)))
		return K95_PRIMARY_MONITOR;
	return NULL;
}

K95IMP("USER32", HMONITOR, MonitorFromWindow, 8, (HWND hwnd, DWORD dwFlags), (hwnd, dwFlags))
{
	RECT rc;
	if ((dwFlags & (MONITOR_DEFAULTTOPRIMARY | MONITOR_DEFAULTTONEAREST)) ||
			(IsWindow(hwnd) && !IsIconic(hwnd) && GetWindowRect(hwnd, &rc) &&
			 rc.right > 0 && rc.bottom > 0 && rc.left < GetSystemMetrics(SM_CXSCREEN) &&
			 rc.top < GetSystemMetrics(SM_CYSCREEN)) || (IsWindow(hwnd) && IsIconic(hwnd)))
		return K95_PRIMARY_MONITOR;
	return NULL;
}

K95IMP("USER32", BOOL, GetMonitorInfoA, 8, (HMONITOR hMonitor, LPMONITORINFO lpmi), (hMonitor, lpmi))
{
	if (hMonitor != K95_PRIMARY_MONITOR || !lpmi ||
			(lpmi->cbSize != sizeof(MONITORINFO) && lpmi->cbSize != sizeof(MONITORINFOEXA)))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	SetRect(&lpmi->rcMonitor, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
	if (!SystemParametersInfoA(SPI_GETWORKAREA, 0, &lpmi->rcWork, 0))
		lpmi->rcWork = lpmi->rcMonitor;
	lpmi->dwFlags = MONITORINFOF_PRIMARY;
	if (lpmi->cbSize == sizeof(MONITORINFOEXA))
		lstrcpyA(((LPMONITORINFOEXA) lpmi)->szDevice, "DISPLAY");
	return TRUE;
}

K95IMP("USER32", BOOL, EnumDisplayMonitors, 16, (HDC hdc, LPCRECT lprcClip, MONITORENUMPROC lpfnEnum, LPARAM dwData),
		(hdc, lprcClip, lpfnEnum, dwData))
{
	RECT rc, clip;
	SetRect(&rc, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
	if (hdc)
	{
		if (GetClipBox(hdc, &clip) == ERROR)
			return FALSE;
		if (!IntersectRect(&rc, &rc, &clip))
			return TRUE;
	}
	if (lprcClip && !IntersectRect(&rc, &rc, lprcClip))
		return TRUE;
	return lpfnEnum ? lpfnEnum(K95_PRIMARY_MONITOR, hdc, &rc, dwData) : FALSE;
}

K95IMP("USER32", BOOL, EnumDisplayDevicesA, 16, (LPCSTR lpDevice, DWORD iDevNum, PDISPLAY_DEVICEA lpDisplayDevice,
		DWORD dwFlags), (lpDevice, iDevNum, lpDisplayDevice, dwFlags))
{
	if (lpDevice || iDevNum != 0 || !lpDisplayDevice || lpDisplayDevice->cb < sizeof(DISPLAY_DEVICEA))
		return FALSE;
	memset((BYTE*) lpDisplayDevice + sizeof(DWORD), 0, sizeof(DISPLAY_DEVICEA) - sizeof(DWORD));
	lstrcpyA(lpDisplayDevice->DeviceName, "\\\\.\\DISPLAY1");
	lstrcpyA(lpDisplayDevice->DeviceString, "Display");
	lpDisplayDevice->StateFlags = DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE;
	return TRUE;
}

K95IMP("USER32", BOOL, EnumDisplaySettingsExA, 16, (LPCSTR lpszDeviceName, DWORD iModeNum, LPDEVMODEA lpDevMode,
		DWORD dwFlags), (lpszDeviceName, iModeNum, lpDevMode, dwFlags))
{
	return EnumDisplaySettingsA(lpszDeviceName, iModeNum, lpDevMode);
}

K95IMP("USER32", LONG, ChangeDisplaySettingsExA, 20, (LPCSTR lpszDeviceName, LPDEVMODEA lpDevMode, HWND hwnd,
		DWORD dwflags, LPVOID lParam), (lpszDeviceName, lpDevMode, hwnd, dwflags, lParam))
{
	return ChangeDisplaySettingsA(lpDevMode, dwflags);
}

/* ---- input ---- */
K95IMP("USER32", UINT, SendInput, 12, (UINT cInputs, LPINPUT pInputs, int cbSize), (cInputs, pInputs, cbSize))
{
	UINT i;
	if (cbSize != sizeof(INPUT) || !pInputs)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return 0;
	}
	for (i = 0 ; i < cInputs ; i++)
	{
		if (pInputs[i].type == INPUT_KEYBOARD)
			keybd_event((BYTE) pInputs[i].ki.wVk, (BYTE) pInputs[i].ki.wScan,
					pInputs[i].ki.dwFlags & (KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP), pInputs[i].ki.dwExtraInfo);
		else if (pInputs[i].type == INPUT_MOUSE)
			mouse_event(pInputs[i].mi.dwFlags, pInputs[i].mi.dx, pInputs[i].mi.dy, pInputs[i].mi.mouseData,
					pInputs[i].mi.dwExtraInfo);
	}
	return cInputs;
}

/* COMCTL32 4.70 and later (Internet Explorer 3+) offer the same function to Windows 95 */
K95IMP("USER32", BOOL, TrackMouseEvent, 4, (LPTRACKMOUSEEVENT lpEventTrack), (lpEventTrack))
{
	typedef BOOL (WINAPI *tme_t)(LPTRACKMOUSEEVENT);
	static tme_t tme;
	if (!tme)
	{
		HMODULE h = LoadLibraryA("COMCTL32.DLL");
		tme = h ? (tme_t) GetProcAddress(h, "_TrackMouseEvent") : NULL;
	}
	if (tme)
		return tme(lpEventTrack);
	not_implemented();
	return FALSE;
}

K95IMP("USER32", BOOL, GetCursorInfo, 4, (PCURSORINFO pci), (pci))
{
	if (!pci || pci->cbSize != sizeof(CURSORINFO))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	pci->flags = CURSOR_SHOWING;
	pci->hCursor = GetCursor();
	return GetCursorPos(&pci->ptScreenPos);
}

/* ---- windows ---- */
K95IMP("USER32", BOOL, GetWindowInfo, 8, (HWND hwnd, PWINDOWINFO pwi), (hwnd, pwi))
{
	if (!pwi || !IsWindow(hwnd))
	{
		SetLastError(ERROR_INVALID_WINDOW_HANDLE);
		return FALSE;
	}
	GetWindowRect(hwnd, &pwi->rcWindow);
	GetClientRect(hwnd, &pwi->rcClient);
	MapWindowPoints(hwnd, NULL, (LPPOINT) &pwi->rcClient, 2);
	pwi->dwStyle = GetWindowLongA(hwnd, GWL_STYLE);
	pwi->dwExStyle = GetWindowLongA(hwnd, GWL_EXSTYLE);
	pwi->dwWindowStatus = GetActiveWindow() == hwnd ? WS_ACTIVECAPTION : 0;
	pwi->cxWindowBorders = pwi->rcClient.left - pwi->rcWindow.left;
	pwi->cyWindowBorders = pwi->rcWindow.bottom - pwi->rcClient.bottom;
	pwi->atomWindowType = (ATOM) GetClassLongA(hwnd, GCW_ATOM);
	pwi->wCreatorVersion = 0x0400;
	return TRUE;
}

K95IMP("USER32", BOOL, GetGUIThreadInfo, 8, (DWORD idThread, PGUITHREADINFO pgui), (idThread, pgui))
{
	HWND fg = GetForegroundWindow();
	POINT pt;
	if (!pgui || pgui->cbSize != sizeof(GUITHREADINFO))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	memset((BYTE*) pgui + sizeof(DWORD), 0, sizeof(GUITHREADINFO) - sizeof(DWORD));
	if (idThread && fg && GetWindowThreadProcessId(fg, NULL) != idThread && idThread != GetCurrentThreadId())
		return TRUE; /* not the foreground thread: nothing active there */
	pgui->hwndActive = idThread == GetCurrentThreadId() ? GetActiveWindow() : fg;
	pgui->hwndFocus = GetFocus();
	pgui->hwndCapture = GetCapture();
	if (GetCaretPos(&pt))
		SetRect(&pgui->rcCaret, pt.x, pt.y, pt.x + 1, pt.y + 1);
	return TRUE;
}

K95IMP("USER32", BOOL, FlashWindowEx, 4, (PFLASHWINFO pfwi), (pfwi))
{
	if (!pfwi || pfwi->cbSize != sizeof(FLASHWINFO))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return FlashWindow(pfwi->hwnd, pfwi->dwFlags != FLASHW_STOP);
}

K95IMP("USER32", BOOL, AnimateWindow, 12, (HWND hWnd, DWORD dwTime, DWORD dwFlags), (hWnd, dwTime, dwFlags))
{
	ShowWindow(hWnd, (dwFlags & AW_HIDE) ? SW_HIDE : ((dwFlags & AW_ACTIVATE) ? SW_SHOW : SW_SHOWNA));
	return TRUE;
}

K95IMP("USER32", DWORD, InSendMessageEx, 4, (LPVOID lpReserved), (lpReserved))
{
	return InSendMessage() ? ISMEX_SEND : ISMEX_NOSEND;
}

K95IMP("USER32", HWND, RealChildWindowFromPoint, 12, (HWND hwndParent, POINT ptParentClientCoords),
		(hwndParent, ptParentClientCoords))
{
	return ChildWindowFromPointEx(hwndParent, ptParentClientCoords, CWP_SKIPINVISIBLE);
}

K95IMP("USER32", UINT, GetWindowModuleFileNameA, 12, (HWND hwnd, LPSTR pszFileName, UINT cchFileNameMax),
		(hwnd, pszFileName, cchFileNameMax))
{
	if (!IsWindow(hwnd))
	{
		SetLastError(ERROR_INVALID_WINDOW_HANDLE);
		return 0;
	}
	return GetModuleFileNameA((HMODULE) GetWindowLongA(hwnd, GWL_HINSTANCE), pszFileName, cchFileNameMax);
}

K95IMP("USER32", void, NotifyWinEvent, 16, (DWORD event, HWND hwnd, LONG idObject, LONG idChild),
		(event, hwnd, idObject, idChild))
{
	/* no accessibility events on 95 */
}

K95IMP("USER32", LRESULT, BroadcastSystemMessageA, 20, (DWORD flags, LPDWORD lpInfo, UINT Msg, WPARAM wParam,
		LPARAM lParam), (flags, lpInfo, Msg, wParam, lParam))
{
	/* Windows 95 exports the same function without the A */
	typedef LRESULT (WINAPI *bsm_t)(DWORD, LPDWORD, UINT, WPARAM, LPARAM);
	bsm_t bsm = (bsm_t) k95_bind("USER32", "BroadcastSystemMessage");
	if (bsm)
		return bsm(flags, lpInfo, Msg, wParam, lParam);
	not_implemented();
	return -1;
}



K95IMP("USER32", BOOL, GetAltTabInfo, 20,
		(HWND hwnd, int iItem, PALTTABINFO pati, LPSTR pszItemText, UINT cchItemText),
		(hwnd, iItem, pati, pszItemText, cchItemText))
{
	not_implemented();
	return FALSE;
}

K95IMP("USER32", HWND, GetAncestor, 8, (HWND hwnd, UINT gaFlags), (hwnd, gaFlags))
{
	HWND parent;

	if (!IsWindow(hwnd))
	{
		SetLastError(ERROR_INVALID_WINDOW_HANDLE);
		return NULL;
	}
	switch (gaFlags)
	{
	case GA_PARENT: /* the parent window, the desktop for a top-level window - never the owner */
		if (GetWindowLongA(hwnd, GWL_STYLE) & WS_CHILD)
			return GetParent(hwnd);
		return GetDesktopWindow();
	case GA_ROOT: /* the top-level window above hwnd */
		while ((GetWindowLongA(hwnd, GWL_STYLE) & WS_CHILD) && (parent = GetParent(hwnd)) != NULL)
			hwnd = parent;
		return hwnd;
	case GA_ROOTOWNER: /* GA_ROOT, then the owners (GetParent returns the owner of a top-level window) */
		while ((parent = GetParent(hwnd)) != NULL)
			hwnd = parent;
		return hwnd;
	default:
		return NULL;
	}
}

K95IMP("USER32", UINT, RealGetWindowClass, 12, (HWND hwnd, LPSTR pszType, UINT cchType),
		(hwnd, pszType, cchType))
{
	return (UINT) GetClassNameA(hwnd, pszType, (int) cchType);
}

K95IMP("USER32", HWINEVENTHOOK, SetWinEventHook, 28,
		(DWORD eventMin, DWORD eventMax, HMODULE hmodWinEventProc, WINEVENTPROC pfnWinEventProc,
		 DWORD idProcess, DWORD idThread, DWORD dwFlags),
		(eventMin, eventMax, hmodWinEventProc, pfnWinEventProc, idProcess, idThread, dwFlags))
{
	not_implemented();
	return NULL;
}

K95IMP("USER32", BOOL, UnhookWinEvent, 4, (HWINEVENTHOOK hWinEventHook), (hWinEventHook))
{
	not_implemented();
	return FALSE;
}

K95IMP("USER32", DWORD, MsgWaitForMultipleObjectsEx, 20,
		(DWORD nCount, const HANDLE* pHandles, DWORD dwMilliseconds, DWORD dwWakeMask, DWORD dwFlags),
		(nCount, pHandles, dwMilliseconds, dwWakeMask, dwFlags))
{
	/* no alertable wait and no MWMO_INPUTAVAILABLE on 95 */
	return MsgWaitForMultipleObjects(nCount, (HANDLE*) pHandles, (dwFlags & MWMO_WAITALL) != 0, dwMilliseconds,
			dwWakeMask);
}
