/*
 *  k98ui - GetClipboardSequenceNumber and BlockInput test (GPL v2). Windows 98 has both; on Windows 95 KernelEx
 *  provides them (a clipboard viewer in MPREXE, a journal playback hook). Output k98ui.log in the current
 *  directory. Timing: the window takes the focus; 4 s after start input is blocked for 10 s, then free for
 *  10 s - the test harness types "abc" into the VM in each phase, so the log shows how many keys arrived.
 *  Build (no SSE, Windows 4.0):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,windows:4.0 -o k98ui.exe k98ui.c -luser32 -lkernel32
 */
#define WINVER 0x0500
#include <windows.h>
#include <stdio.h>
#include <string.h>

static FILE* g;
#define P(...) do { fprintf(g, __VA_ARGS__); fprintf(g, "\n"); fflush(g); } while (0)

static int keys;
static HMENU popup;

static LRESULT CALLBACK wp(HWND h, UINT m, WPARAM w, LPARAM l)
{
	if (m == WM_KEYDOWN)
		keys++;
	if (m == WM_COMMAND && !l)
		P("WM_COMMAND id %u", LOWORD(w));
	if (m == 0x0126)        /* WM_MENUCOMMAND */
		P("WM_MENUCOMMAND wParam %08lx lParam is %s (%08lx; File %08lx, bar %08lx)", (DWORD) w,
				(HMENU) l == popup ? "the File menu" : (HMENU) l == GetMenu(h) ? "the menu bar" : l ? "another handle" : "0",
				(DWORD) l, (DWORD) popup, (DWORD) GetMenu(h));
	return DefWindowProcA(h, m, w, l);
}

static void pump(DWORD ms)
{
	DWORD end = GetTickCount() + ms;
	MSG msg;
	while ((LONG) (end - GetTickCount()) > 0)
	{
		while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE))
		{
			TranslateMessage(&msg);
			DispatchMessageA(&msg);
		}
		Sleep(20);
	}
}

static void set_text(HWND h, const char* t)
{
	HGLOBAL m = GlobalAlloc(GMEM_MOVEABLE | GMEM_DDESHARE, strlen(t) + 1);
	strcpy((char*) GlobalLock(m), t);
	GlobalUnlock(m);
	if (OpenClipboard(h))
	{
		EmptyClipboard();
		SetClipboardData(CF_TEXT, m);
		CloseClipboard();
	}
}

int WINAPI WinMain(HINSTANCE inst, HINSTANCE prev, LPSTR cmd, int show)
{
	WNDCLASSA wc;
	HWND h;
	DWORD s0, s1, s2;
	BOOL r;

	g = fopen("k98ui.log", "w");
	if (!g)
		return 99;
	memset(&wc, 0, sizeof(wc));
	wc.lpfnWndProc = wp;
	wc.hInstance = inst;
	wc.lpszClassName = "k98ui";
	wc.hbrBackground = (HBRUSH) (COLOR_WINDOW + 1);
	RegisterClassA(&wc);
	h = CreateWindowA("k98ui", "k98ui", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, 300, 200, NULL, NULL, inst, NULL);
	SetForegroundWindow(h);
	SetFocus(h);

	s0 = GetClipboardSequenceNumber();
	set_text(h, "first");
	pump(300);
	s1 = GetClipboardSequenceNumber();
	set_text(h, "second");
	pump(300);
	s2 = GetClipboardSequenceNumber();
	P("GetClipboardSequenceNumber %s: changes raise it %d %d (start nonzero %d)", s0 ? "works" : "returns 0", s1 > s0,
			s2 > s1, s0 != 0);

	pump(4000 - 600);
	r = BlockInput(TRUE);
	P("BlockInput(TRUE) = %d", r);
	keys = 0;
	pump(10000);
	P("keys while blocked: %d", keys);
	r = BlockInput(FALSE);
	P("BlockInput(FALSE) = %d", r);
	keys = 0;
	SetForegroundWindow(h);
	SetFocus(h);
	pump(10000);
	P("keys after unblocking: %d", keys);

	{
		/* MNS_NOTIFYBYPOS: Alt, Down (open File), Down (second item), Enter */
		HMENU bar = CreateMenu();
		MENUINFO mi;
		BYTE seq[] = { VK_MENU, VK_DOWN, VK_DOWN, VK_RETURN };
		int i;
		popup = CreatePopupMenu();
		AppendMenuA(popup, MF_STRING, 101, "One");
		AppendMenuA(popup, MF_STRING, 102, "Two");
		AppendMenuA(bar, MF_POPUP, (UINT_PTR) popup, "File");
		SetMenu(h, bar);
		memset(&mi, 0, sizeof(mi));
		mi.cbSize = sizeof(mi);
		mi.fMask = MIM_STYLE | MIM_APPLYTOSUBMENUS;
		mi.dwStyle = MNS_NOTIFYBYPOS;
		P("SetMenuInfo(MNS_NOTIFYBYPOS) = %d", SetMenuInfo(bar, &mi));
		SetForegroundWindow(h);
		SetFocus(h);
		pump(500);
		for (i = 0 ; i < 4 ; i++)        /* queued at once: the menu loop that Alt starts reads them */
		{
			keybd_event(seq[i], 0, 0, 0);
			keybd_event(seq[i], 0, KEYEVENTF_KEYUP, 0);
		}
		pump(3000);
		mi.dwStyle = 0;
		SetMenuInfo(bar, &mi);
		P("without the style:");
		for (i = 0 ; i < 4 ; i++)        /* queued at once: the menu loop that Alt starts reads them */
		{
			keybd_event(seq[i], 0, 0, 0);
			keybd_event(seq[i], 0, KEYEVENTF_KEYUP, 0);
		}
		pump(3000);
	}
	P("END");
	fclose(g);
	DestroyWindow(h);
	return 0;
}
