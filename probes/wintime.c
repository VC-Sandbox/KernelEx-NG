/*
 * wintime.c - a timeline of another program's windows: WINTIME.EXE program.exe seconds logfile [command line]
 *
 * Optionally starts the command, then 5 times a second lists the top-level windows of program.exe: a window that appears, vanishes,
 * is shown / hidden / enabled / retitled leaves a line, and every UI thread gets a WM_NULL with a 300 ms limit: a line when it stops
 * answering and one when it answers again (with the time in between). While C:\WINTIME.DMP exists,
 * kexnt is asked for a thread dump (KEXHANG_<program>.LOG) each time that happens;
 * the file is copied to <logfile>H when the program ends (its next start begins a new one). Build NEXT (SharePoint Workspace:
 * how long does it not answer?).  i686-w64-mingw32-gcc -O2 -o wintime.exe wintime.c -luser32
 */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define MAXW 400
static struct { HWND h; DWORD tid; BOOL vis, en, seen; char title[80], cls[64]; } w[MAXW]; static int nw;
static struct { DWORD tid, since; } hung[64]; static int nh;
static DWORD pid, t0; static HANDLE lf;

static void say(const char *f, ...)
{
    char b[600]; int n = wsprintfA(b, "%6lu.%lu ", (GetTickCount() - t0) / 1000, (GetTickCount() - t0) % 1000 / 100); DWORD d; va_list a;
    va_start(a, f); n += wvsprintfA(b + n, f, a); va_end(a); lstrcatA(b, "\r\n");
    WriteFile(lf, b, lstrlenA(b), &d, NULL); FlushFileBuffers(lf);
}
static DWORD find(const char *exe)
{
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0); PROCESSENTRY32 p; DWORD r = 0;
    p.dwSize = sizeof p;
    if (Process32First(s, &p)) do { const char *b = strrchr(p.szExeFile, '\\'); b = b ? b + 1 : p.szExeFile; if (!lstrcmpiA(b, exe)) r = p.th32ProcessID; } while (Process32Next(s, &p));
    CloseHandle(s); return r;
}
/* the thread dump of `tid` just written: its ESI is the critical section it waits for when it waits for one; name the owner (KERNEL32's
 * object behind the critical section holds the owner's control block; a thread id is its database's address XOR a constant) */
static void owner(const char *log, DWORD tid)
{
    HANDLE f = CreateFileA(log, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL), p; DWORD n = 0, sz, cs[6], esi, k; char *b, key[40], *q;
    if (f == INVALID_HANDLE_VALUE) return;
    sz = GetFileSize(f, NULL); b = (char *)calloc(1, sz + 1); ReadFile(f, b, sz, &n, NULL); CloseHandle(f);
    wsprintfA(key, "--- thread %08lx", tid);
    if ((q = strstr(b, key)) != NULL && (q = strstr(q, "ESI=")) != NULL) {
        esi = strtoul(q + 4, NULL, 16); p = OpenProcess(PROCESS_VM_READ, FALSE, pid);
        if (ReadProcessMemory(p, (void *)esi, cs, 24, &n)) {
            say("waits for %08lx: %08lx %08lx %08lx %08lx %08lx %08lx", esi, cs[0], cs[1], cs[2], cs[3], cs[4], cs[5]);
            if (cs[0] == 4 && cs[1] > 0x80000000 && cs[1] < 0xc0000000) {      /* word 1: KERNEL32's object, in the shared area */
                DWORD *o = (DWORD *)cs[1], tib; __asm__("movl %%fs:0x18, %0" : "=r"(tib));
                k = (tib - 8) ^ GetCurrentThreadId();                   /* thread id -> database; its control block at +54h / +58h */
                for (q = b; (q = strstr(q, "--- thread ")) != NULL; ) {
                    DWORD t = strtoul(q += 11, NULL, 16), *d = (DWORD *)(t ^ k);
                    if (!IsBadReadPtr(d, 96) && (d[21] == o[2] || d[22] == o[2])) { q[lstrlenA(q) > 100 ? 100 : lstrlenA(q)] = 0; say("  owner: thread %08lx, count %lu: %s", t, o[1], q); break; }
                }
            }
        }
        CloseHandle(p);
    }
    free(b);
}
static BOOL CALLBACK each(HWND h, LPARAM l)
{
    DWORD p = 0, t = GetWindowThreadProcessId(h, &p); int i; char ti[80] = ""; BOOL v, e; RECT r;
    if (p != pid) return TRUE;
    for (i = 0; i < nw && w[i].h != h; i++) ;
    v = IsWindowVisible(h); e = IsWindowEnabled(h); GetWindowTextA(h, ti, 79); GetWindowRect(h, &r);
    if (i == nw) {
        if (nw == MAXW) return TRUE;
        nw++; w[i].h = h; w[i].tid = t; GetClassNameA(h, w[i].cls, 63); w[i].vis = -1;
    }
    w[i].seen = TRUE;
    if (w[i].vis != v || w[i].en != e || lstrcmpA(w[i].title, ti)) {
        if (v || w[i].vis == TRUE) say("window %04x thread %08lx %s \"%s\" %s%s (%ld,%ld %ldx%ld)", (int)(INT_PTR)h, t, w[i].cls, ti, v ? "visible" : "hidden", e ? "" : " disabled", r.left, r.top, r.right - r.left, r.bottom - r.top);
        w[i].vis = v; w[i].en = e; lstrcpyA(w[i].title, ti);
    }
    return TRUE;
}
int main(int c, char **v)
{
    DWORD secs, end; int i, j; HANDLE ph = NULL; static DWORD tids[64]; int nt;
    if (c < 4) return 1;
    secs = atoi(v[2]); lf = CreateFileA(v[3], GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL); t0 = GetTickCount();
    if (c > 4) { STARTUPINFOA si = { sizeof si }; PROCESS_INFORMATION pi; char cl[300]; lstrcpyA(cl, v[4]); say("start %s: %d", cl, CreateProcessA(NULL, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)); }
    for (end = t0 + secs * 1000; (LONG)(GetTickCount() - end) < 0; Sleep(200)) {
        if (!pid) { pid = find(v[1]); if (!pid) continue; ph = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, pid); say("process %08lx found", pid); }
        if (ph && !WaitForSingleObject(ph, 0)) { DWORD x = 0; GetExitCodeProcess(ph, &x); say("process ended, code %08lx", x);
            { char a[MAX_PATH], b[MAX_PATH]; int k; GetWindowsDirectoryA(a, 200); lstrcatA(a, "\\KEXLOGS\\KEXHANG_"); k = lstrlenA(a); lstrcatA(a, v[1]); lstrcpyA(b, v[3]); lstrcatA(b, "H"); lstrcpyA(strrchr(a + k, '.'), ".LOG"); CopyFileA(a, b, FALSE); }
            break; }
        for (i = 0; i < nw; i++) w[i].seen = FALSE;
        EnumWindows(each, 0);
        for (i = 0; i < nw; i++) if (!w[i].seen) { if (w[i].vis == TRUE) say("window %04x gone (%s)", (int)(INT_PTR)w[i].h, w[i].cls); w[i] = w[--nw]; i--; }
        for (nt = i = 0; i < nw; i++) {
            DWORD_PTR r; DWORD t = GetTickCount(); BOOL ok;
            for (j = 0; j < nt && tids[j] != w[i].tid; j++) ;
            if (j < nt || nt == 64) continue;
            tids[nt++] = w[i].tid;
            ok = SendMessageTimeoutA(w[i].h, WM_NULL, 0, 0, SMTO_NORMAL, 300, &r) != 0;
            if (!ok && !IsWindow(w[i].h)) continue;
            for (j = 0; j < nh && hung[j].tid != w[i].tid; j++) ;
            if (!ok && j == nh && nh < 64) { hung[nh].tid = w[i].tid; hung[nh++].since = t; say("thread %08lx (%s \"%s\") does not answer", w[i].tid, w[i].cls, w[i].title);
                if (GetFileAttributesA("C:\\WINTIME.DMP") != (DWORD)-1) { HANDLE e = OpenEventA(EVENT_MODIFY_STATE, FALSE, "KexNG_ThreadDump"); if (e) { Sleep(700); PulseEvent(e); CloseHandle(e); say("thread dump asked for"); { char a[MAX_PATH]; int k; GetWindowsDirectoryA(a, 200); lstrcatA(a, "\\KEXLOGS\\KEXHANG_"); k = lstrlenA(a); lstrcatA(a, v[1]); lstrcpyA(strrchr(a + k, '.'), ".LOG"); Sleep(1200); owner(a, w[i].tid); } } } }
            if (ok && j < nh) { say("thread %08lx answers again after %lu ms", w[i].tid, GetTickCount() - hung[j].since); hung[j] = hung[--nh]; }
        }
    }
    say("end"); return 0;
}
