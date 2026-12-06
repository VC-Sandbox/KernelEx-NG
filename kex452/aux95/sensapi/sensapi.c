/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  SENSAPI.DLL for Windows 95 (Windows 98 SE has it, from the System Event Notification Service):
 *  IsNetworkAlive - a LAN when the machine has an IP address other than loopback, a WAN when Dial-Up Networking
 *  has a connection; IsDestinationReachable - the name resolves (or is an address) and the network is alive.
 *  WSOCK32 and RASAPI32 are loaded only while asking.
 */
#include "../aux95.h"
#include <winsock.h>
#include <sensapi.h>

typedef int (PASCAL* WSASTARTUP)(WORD, LPWSADATA);
typedef int (PASCAL* WSACLEANUP)(void);
typedef int (PASCAL* GETHOSTNAME)(char*, int);
typedef struct hostent* (PASCAL* GETHOSTBYNAME)(const char*);
typedef unsigned long (PASCAL* INETADDR)(const char*);
typedef DWORD (WINAPI* RASENUM)(void*, LPDWORD, LPDWORD);

/* NETWORK_ALIVE_LAN / _WAN flags of this machine, 0 when none */
static DWORD alive_flags(void)
{
	DWORD f = 0;
	HMODULE ws = LoadLibraryA("WSOCK32.DLL"), ras;
	if (ws)
	{
		WSASTARTUP start = (WSASTARTUP) GetProcAddress(ws, "WSAStartup");
		WSACLEANUP clean = (WSACLEANUP) GetProcAddress(ws, "WSACleanup");
		GETHOSTNAME ghn = (GETHOSTNAME) GetProcAddress(ws, "gethostname");
		GETHOSTBYNAME ghbn = (GETHOSTBYNAME) GetProcAddress(ws, "gethostbyname");
		WSADATA wd;
		if (start && clean && ghn && ghbn && !start(0x101, &wd))
		{
			char name[256];
			struct hostent* he;
			if (!ghn(name, sizeof(name)) && (he = ghbn(name)) && he->h_addrtype == AF_INET)
			{
				int i;
				for (i = 0 ; he->h_addr_list[i] ; i++)
					if ((BYTE) he->h_addr_list[i][0] != 127 && *(DWORD*) he->h_addr_list[i])
						f |= NETWORK_ALIVE_LAN;
			}
			clean();
		}
		FreeLibrary(ws);
	}
	if ((ras = LoadLibraryA("RASAPI32.DLL")) != NULL)
	{
		RASENUM e = (RASENUM) GetProcAddress(ras, "RasEnumConnectionsA");
		DWORD buf[103] = { 412 }, cb = sizeof(buf), n = 0;      /* one RASCONNA (Windows 95 size 412) */
		if (e && !e(buf, &cb, &n) && n)
			f |= NETWORK_ALIVE_WAN;
		FreeLibrary(ras);
	}
	return f;
}

X95 BOOL WINAPI x95_IsNetworkAlive(LPDWORD lpdwFlags)
{
	DWORD f = alive_flags();
	if (lpdwFlags)
		*lpdwFlags = f;
	SetLastError(0);
	return f != 0;
}

X95 BOOL WINAPI x95_IsDestinationReachableA(LPCSTR lpszDestination, LPQOCINFO lpQOCInfo)
{
	HMODULE ws;
	BOOL found = FALSE;
	DWORD f;
	if (!lpszDestination)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	if (!(f = alive_flags()))
	{
		SetLastError(0);
		return FALSE;
	}
	if ((ws = LoadLibraryA("WSOCK32.DLL")) != NULL)
	{
		WSASTARTUP start = (WSASTARTUP) GetProcAddress(ws, "WSAStartup");
		WSACLEANUP clean = (WSACLEANUP) GetProcAddress(ws, "WSACleanup");
		GETHOSTBYNAME ghbn = (GETHOSTBYNAME) GetProcAddress(ws, "gethostbyname");
		INETADDR ia = (INETADDR) GetProcAddress(ws, "inet_addr");
		WSADATA wd;
		if (start && clean && ghbn && ia && !start(0x101, &wd))
		{
			/* a name, an address or a URL ("http://host/...") */
			char host[256];
			const char* p = lpszDestination;
			int i = 0;
			if (strstr(p, "://"))
				p = strstr(p, "://") + 3;
			while (*p && *p != '/' && *p != ':' && i < 255)
				host[i++] = *p++;
			host[i] = 0;
			found = ia(host) != INADDR_NONE || ghbn(host) != NULL;
			clean();
		}
		FreeLibrary(ws);
	}
	if (found && lpQOCInfo && lpQOCInfo->dwSize >= sizeof(QOCINFO))
	{
		lpQOCInfo->dwFlags = f;
		lpQOCInfo->dwInSpeed = lpQOCInfo->dwOutSpeed = (f & NETWORK_ALIVE_LAN) ? 10000000 : 28800;
	}
	SetLastError(found ? 0 : ERROR_HOST_UNREACHABLE);
	return found;
}

X95 BOOL WINAPI x95_IsDestinationReachableW(LPCWSTR lpszDestination, LPQOCINFO lpQOCInfo)
{
	char a[512];
	if (!lpszDestination || !WideCharToMultiByte(CP_ACP, 0, lpszDestination, -1, a, sizeof(a), NULL, NULL))
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}
	return x95_IsDestinationReachableA(a, lpQOCInfo);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
