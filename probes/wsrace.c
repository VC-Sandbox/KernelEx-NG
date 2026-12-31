/* wsrace.c - WSRACE.EXE out rounds: a process starts Winsock on one thread while a DLL that uses it is being loaded on another (its DllMain loads IPHLPAPI.DLL, as
 * Supermium's P_IPHLPA.DLL does). Windows 98 takes WS2_32's lock and the loader lock in opposite order in the two: both wait for ever.
 * WSRACED.DLL: -DDLL -shared. Both with subsystem 6. Every other four processes ask for WSAStartup by its number. Counts the processes that are not through after 5 s. */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#ifdef DLL
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { if (r == DLL_PROCESS_ATTACH) { HANDLE e = OpenEventA(EVENT_ALL_ACCESS, 0, "wsrace_go"); char b[16]; DWORD t; SetEvent(e); GetEnvironmentVariableA("WSR", b, 16); t = GetTickCount() + atoi(b); while ((LONG)(GetTickCount() - t) < 0) ;
    LoadLibraryA("IPHLPAPI.DLL"); } return TRUE; }
#else
static HANDLE go; static DWORD WINAPI net(LPVOID p) { WSADATA d; WaitForSingleObject(go, 10000); if (GetEnvironmentVariableA("WSN", 0, 0)) { int (WINAPI *f)(WORD, LPWSADATA) = (void *)GetProcAddress(GetModuleHandleA("WS2_32.DLL"), (LPCSTR)115); return (DWORD)f(0x202, &d); } return (DWORD)WSAStartup(0x202, &d); }
int main(int c, char **v)
{
    if (c > 1 && !strcmp(v[1], "-c")) { DWORD i, x = 9; HANDLE t; go = CreateEventA(0, 1, 0, "wsrace_go"); t = CreateThread(0, 0, net, 0, 0, &i); Sleep(20); if (!LoadLibraryA("C:\\WSRACED.DLL")) return 3; WaitForSingleObject(t, INFINITE); GetExitCodeThread(t, &x); return x ? 4 : 0; }
    else { FILE *o = fopen(v[1], "w"); int r, n = atoi(v[2]), hung = 0, bad = 0; char me[260], cmd[300], b[8]; GetModuleFileNameA(0, me, 260); wsprintfA(cmd, "\"%s\" -c", me);
        for (r = 0; r < n; r++) { STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; DWORD x = 9; SetEnvironmentVariableA("WSN", r & 4 ? "1" : 0); wsprintfA(b, "%d", r % 4); SetEnvironmentVariableA("WSR", b); if (!CreateProcessA(me, cmd, 0, 0, 0, 0, 0, 0, &si, &pi)) break;
            if (WaitForSingleObject(pi.hProcess, 5000)) { hung++; TerminateProcess(pi.hProcess, 9); } else { GetExitCodeProcess(pi.hProcess, &x); if (x) bad++; } CloseHandle(pi.hThread); CloseHandle(pi.hProcess); if (hung > 9) { r++; break; } }
        fprintf(o, "%d processes, %d waited for ever, %d other errors\n", r, hung, bad); fclose(o); return hung; }
}
#endif
