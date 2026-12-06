/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  RasConnectionNotificationA/W for Windows 95 (see k95.h): 95's Dial-Up Networking has RasEnumConnectionsA but
 *  no change notification. A watcher thread per process looks at the connection list once a second and sets the
 *  caller's event when a watched connection comes or goes. RASAPI32 is looked up at run time (kexbases does not
 *  import it; the calling program has it loaded).
 */

#include "k95.h"
#include <string.h>

#define RASCN_Connection 0x00000001
#define RASCN_Disconnection 0x00000002
#define RASCN_BandwidthAdded 0x00000004
#define RASCN_BandwidthRemoved 0x00000008

/* RASCONNA as Windows 95 knows it (WINVER 0x400): dwSize, hrasconn, szEntryName[256 + 1], szDeviceType[16 + 1],
 * szDeviceName[128 + 1] -> 412 bytes */
typedef struct { DWORD dwSize; HANDLE hrasconn; char szEntryName[257]; char szDeviceType[17]; char szDeviceName[129]; } k95_RASCONNA;
typedef DWORD (WINAPI* RASENUMCONN)(k95_RASCONNA*, LPDWORD, LPDWORD);

/* the watch list is per process (k95.h); this process's watcher thread gets it as its parameter */

static int list_conns(HANDLE* out, int max)
{
	/* not cached: statics are shared by all processes, and RASAPI32 may sit elsewhere in another process */
	RASENUMCONN f = NULL;
	k95_RASCONNA rc[16];
	DWORD cb = sizeof(rc), n = 0, i;
	HMODULE h = GetModuleHandleA("RASAPI32.DLL");
	if (h)
		f = (RASENUMCONN) GetProcAddress(h, "RasEnumConnectionsA");
	if (!f)
		return -1;
	rc[0].dwSize = sizeof(k95_RASCONNA);
	if (f(rc, &cb, &n) != 0)
		return -1;
	for (i = 0 ; i < n && (int) i < max ; i++)
		out[i] = rc[i].hrasconn;
	return n;
}

static BOOL has(HANDLE* l, int n, HANDLE c)
{
	int i;
	for (i = 0 ; i < n ; i++)
		if (l[i] == c)
			return TRUE;
	return FALSE;
}

static DWORD WINAPI watcher(LPVOID param)
{
	k95_proc* p = (k95_proc*) param;
	for (;;)
	{
		HANDLE l[16];
		int i, n, active = 0;
		Sleep(1000);
		n = list_conns(l, 16);
		if (n < 0)
			continue;
		EnterCriticalSection(&p->cs);
		for (i = 0 ; i < K95_MAX_RASWATCH ; i++)
		{
			if (!p->ras[i].ev)
				continue;
			active++;
			if (p->ras[i].conn == INVALID_HANDLE_VALUE)
			{
				if ((n > p->ras[i].count && (p->ras[i].flags & RASCN_Connection)) ||
						(n < p->ras[i].count && (p->ras[i].flags & RASCN_Disconnection)))
					SetEvent(p->ras[i].ev);
				p->ras[i].count = n;
			}
			else if (p->ras[i].present && !has(l, n, p->ras[i].conn))
			{
				p->ras[i].present = FALSE;
				if (p->ras[i].flags & RASCN_Disconnection)
					SetEvent(p->ras[i].ev);
				CloseHandle(p->ras[i].ev);       /* that connection is gone: the registration ends with it */
				p->ras[i].ev = NULL;
			}
		}
		LeaveCriticalSection(&p->cs);
		(void) active;
	}
	return 0;
}

K95API("RASAPI32", DWORD, RasConnectionNotificationA, 12, (HANDLE hrasconn, HANDLE hEvent, DWORD dwFlags))
{
	HANDLE l[16], ev;
	int i, n, freei = -1;
	k95_proc* p = k95_get_proc();
	if (!p)
		return ERROR_NOT_ENOUGH_MEMORY;
	if (!hEvent || !(dwFlags & (RASCN_Connection | RASCN_Disconnection | RASCN_BandwidthAdded | RASCN_BandwidthRemoved)))
		return ERROR_INVALID_PARAMETER;
	n = list_conns(l, 16);
	if (n < 0)
		return ERROR_CALL_NOT_IMPLEMENTED;
	if (hrasconn != INVALID_HANDLE_VALUE && !has(l, n, hrasconn))
		return ERROR_INVALID_HANDLE;
	/* our own copy of the event, so the caller closing its handle never lets us signal a reused one */
	if (!DuplicateHandle(GetCurrentProcess(), hEvent, GetCurrentProcess(), &ev, 0, FALSE, DUPLICATE_SAME_ACCESS))
		return GetLastError();
	EnterCriticalSection(&p->cs);
	for (i = 0 ; i < K95_MAX_RASWATCH ; i++)
		if (!p->ras[i].ev)
		{
			freei = i;
			break;
		}
	if (freei >= 0)
	{
		p->ras[freei].conn = hrasconn;
		p->ras[freei].ev = ev;
		p->ras[freei].flags = dwFlags;
		p->ras[freei].count = n;
		p->ras[freei].present = TRUE;
	}
	if (freei >= 0 && !p->ras_thread)
	{
		DWORD tid;
		p->ras_thread = CreateThread(NULL, 0, watcher, p, 0, &tid);
	}
	LeaveCriticalSection(&p->cs);
	if (freei < 0)
	{
		CloseHandle(ev);
		return ERROR_NOT_ENOUGH_MEMORY;
	}
	return 0;
}

K95API("RASAPI32", DWORD, RasConnectionNotificationW, 12, (HANDLE hrasconn, HANDLE hEvent, DWORD dwFlags))
{
	return k95_RasConnectionNotificationA(hrasconn, hEvent, dwFlags);
}
