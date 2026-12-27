/*
 * kexswap.c - KEXSWAP.EXE: finishes a program's update of its own files (fpath_ext.c, "moving the file of a running program").
 *
 * On NT a program may rename its running .exe and its loaded DLLs, put new files under the old names and start itself again
 * (Steam's updater does). Windows 98 keeps such files locked while the program runs, so kexnt notes the replacement in
 * WININIT.INI. The restart of Windows would be too late (the program starts its old self and updates again without end), and
 * WININIT.INI knows 8.3 names only (crashhandler.dll would come back as CRASHH~1.DLL). kexnt therefore starts this program:
 *     KEXSWAP.EXE <process id, hex> <folder or -> [command line]
 * It waits for that process to end, puts the new files in place under their long names, takes the lines out of WININIT.INI and
 * starts the command line, if there is one. Files something else still uses stay noted for the restart. Only entries kexnt
 * made (section [kexng]) are touched. A plain Windows 9x program: kernel32 and user32 of 1998 only.
 */
#include <windows.h>
#define SEC 32767
#define INI "WININIT.INI"
static char g_ren[SEC + 2], g_our[SEC + 2];
static char *next(char *p) { return p + lstrlenA(p) + 1; }
static char *eq(char *p) { while (*p && *p != '=') p++; return *p ? p : NULL; }
static void cut(char *b, char *line) { char *e = b, *n = next(line); while (*e) e = next(e); MoveMemory(line, n, (DWORD)(e + 1 - n)); }
/* the long name of the last part, in the same folder */
static BOOL longname(const char *f, char *out)
{
    WIN32_FIND_DATAA d; HANDLE h = FindFirstFileA(f, &d); char *s;
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    FindClose(h);
    lstrcpyA(out, f); for (s = out + lstrlenA(out); s > out && s[-1] != '\\'; s--) ;
    if ((s - out) + lstrlenA(d.cFileName) >= MAX_PATH) return FALSE;
    lstrcpyA(s, d.cFileName); return TRUE;
}
static BOOL put(const char *q, const char *p)     /* q takes the place of p; FALSE: nothing changed */
{
    char lp[MAX_PATH], bak[MAX_PATH]; DWORD a = GetFileAttributesA(p); int i;
    if (GetFileAttributesA(q) == 0xFFFFFFFF) return FALSE;
    if (a == 0xFFFFFFFF) return MoveFileA(q, p);
    if (!longname(p, lp)) return FALSE;
    lstrcpyA(bak, lp); if (lstrlenA(bak) > MAX_PATH - 6) return FALSE;
    lstrcatA(bak, ".kxs"); DeleteFileA(bak);
    if (a & FILE_ATTRIBUTE_READONLY) SetFileAttributesA(p, a & ~FILE_ATTRIBUTE_READONLY);
    for (i = 0; !MoveFileA(lp, bak); i++) { if (i == 20) return FALSE; Sleep(100); }          /* its last handles are just going */
    if (!MoveFileA(q, lp)) { MoveFileA(bak, lp); return FALSE; }
    DeleteFileA(bak); return TRUE;
}
static void swaps(void)
{
    char *o, *r, *e, *q, dst[MAX_PATH], src[MAX_PATH], w[MAX_PATH]; int changed = 0;
    GetPrivateProfileSectionA("rename", g_ren, SEC, INI); GetPrivateProfileSectionA("kexng", g_our, SEC, INI);
    for (o = g_our; *o; ) {
        BOOL ok = FALSE; int n = 0;
        if (!(e = eq(o)) || e - o >= MAX_PATH) { o = next(o); continue; }
        lstrcpynA(dst, o, (int)(e - o) + 1); src[0] = 0;
        for (r = g_ren; *r; r = next(r)) if ((q = eq(r)) != NULL) { *q = 0; if (!lstrcmpiA(r, dst) && lstrlenA(q + 1) < MAX_PATH) { lstrcpyA(src, q + 1); n++; } *q = '='; }
        if (n == 1) ok = put(src, dst);
        else if (!n) { ok = GetFileAttributesA(dst) == 0xFFFFFFFF || DeleteFileA(dst); }        /* moved away, nothing put in its place */
        if (!ok) { o = next(o); continue; }
        for (r = g_ren; *r; ) { BOOL hit = FALSE; if ((q = eq(r)) != NULL) { *q = 0; hit = !lstrcmpiA(r, dst) || (!lstrcmpiA(r, "NUL") && !lstrcmpiA(q + 1, dst)); *q = '='; } if (hit) cut(g_ren, r); else r = next(r); }
        cut(g_our, o); changed = 1;
    }
    if (!changed) return;
    WritePrivateProfileStringA("rename", NULL, NULL, INI); if (g_ren[0]) WritePrivateProfileSectionA("rename", g_ren, INI);
    WritePrivateProfileStringA("kexng", NULL, NULL, INI); if (g_our[0]) WritePrivateProfileSectionA("kexng", g_our, INI);
    WritePrivateProfileStringA(NULL, NULL, NULL, INI);
    if (!g_ren[0] && !g_our[0] && !GetPrivateProfileSectionNamesA(src, sizeof(src), INI) && GetWindowsDirectoryA(w, MAX_PATH - 14)) { lstrcatA(w, "\\" INI); DeleteFileA(w); }
}
int WINAPI WinMain(HINSTANCE in, HINSTANCE pv, LPSTR c, int show)
{
    DWORD pid = 0; char dir[MAX_PATH] = ""; int n = 0; HANDLE h, m; STARTUPINFOA si; PROCESS_INFORMATION pi;
    (void)in; (void)pv; (void)show;
    while (*c == ' ') c++;
    for (; *c && *c != ' '; c++) pid = pid * 16 + (*c <= '9' ? *c - '0' : (*c | 32) - 'a' + 10);
    while (*c == ' ') c++;
    if (*c == '"') { for (c++; *c && *c != '"'; c++) if (n < MAX_PATH - 1) dir[n++] = *c; if (*c) c++; } else while (*c && *c != ' ') c++;
    while (*c == ' ') c++;
    if (!pid) return 1;
    /* a program that starts itself again and waits for that is not kept waiting for ever; without one there is time */
    if ((h = OpenProcess(SYNCHRONIZE, FALSE, pid)) != NULL) { WaitForSingleObject(h, *c ? 60000 : INFINITE); CloseHandle(h); }
    m = CreateMutexA(NULL, FALSE, "KexNG.Swap"); if (m) WaitForSingleObject(m, 60000);
    swaps();
    if (m) { ReleaseMutex(m); CloseHandle(m); }
    if (!*c) return 0;
    ZeroMemory(&si, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, c, NULL, NULL, FALSE, 0, NULL, dir[0] ? dir : NULL, &si, &pi)) return 2;
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); return 0;
}
