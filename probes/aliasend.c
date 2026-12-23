/* aliasend.c - ALIASEND.EXE [vxd path]: what happens to KEXALIAS.VXD's second views when their owner ends (plain Windows 98
 * program). Children make aliases of a section and then: k = are killed, e = exit, c = close the device handle and stay,
 * g = give up the section first (unmap, close) and are killed. The parent holds the device open, looks at the alias
 * addresses afterwards and prints the VxD's counters (version 7). A last check: another handle's aliases stay. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
static char g_vxd[MAX_PATH] = "\\\\.\\C:\\WINDOWS\\KERNELEX\\KEXALIAS.VXD";
static HANDLE dev(void) { return CreateFileA(g_vxd, 0, 0, NULL, 0, 0, NULL); }
static DWORD mk(HANDLE d, DWORD src, DWORD n) { DWORD in[2], o[2] = {0, 0}, got; in[0] = src; in[1] = n; return DeviceIoControl(d, 1, in, 8, o, 8, &got, NULL) ? o[0] : 0; }
static DWORD state(DWORD a) { MEMORY_BASIC_INFORMATION m; return a && VirtualQuery((void *)a, &m, sizeof m) ? m.State : 0; }
static int bad;
static void stats(HANDLE d, const char *w) { DWORD o[3] = {0, 0, 0}, got; BOOL r = DeviceIoControl(d, 7, NULL, 0, o, 12, &got, NULL); printf("  %s: stats %d alive %lu ended %lu with section %lu\n", w, r, o[0], o[1], o[2]); }
static int child(char how, const char *f)
{
    HANDLE d = dev(), s; DWORD *v, a[4]; int i; FILE *o;
    if (d == INVALID_HANDLE_VALUE) return 2;
    s = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x20000, NULL);
    v = (DWORD *)MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0); if (!v) return 3;
    for (i = 0; i < 4; i++) { a[i] = mk(d, (DWORD)v, i & 1 ? 0x20000 : 0x3000); if (!a[i]) return 4; *(DWORD *)a[i] = 100 + i; if (v[0] != 100 + (DWORD)i) return 5; }
    if (how == 'g') { UnmapViewOfFile(v); CloseHandle(s); }
    if (how == 'c') CloseHandle(d);
    o = fopen(f, "w"); fprintf(o, "%lx %lx %lx %lx %lx\n", a[0], a[1], a[2], a[3], (DWORD)v); fclose(o);
    if (how == 'c') { Sleep(50); v[1] = 7; Sleep(3000); return v[1] == 7 ? 0 : 6; }
    if (how != 'e') Sleep(60000);
    ExitProcess(0);
}
int main(int c, char **v)
{
    HANDLE d; char exe[MAX_PATH], cmd[600]; const char *h; DWORD keep, *p; HANDLE s; int r, i;
    if (c > 3 && !strcmp(v[1], "child")) { strcpy(g_vxd, v[4]); return child(v[2][0], v[3]); }
    if (c > 1) sprintf(g_vxd, "\\\\.\\%s", v[1]);
    setvbuf(stdout, NULL, _IONBF, 0);
    if ((d = dev()) == INVALID_HANDLE_VALUE) { printf("no VxD, error %lu\n", GetLastError()); return 1; }
    s = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x4000, NULL); p = (DWORD *)MapViewOfFile(s, FILE_MAP_WRITE, 0, 0, 0);
    keep = mk(d, (DWORD)p, 0x4000); stats(d, "start"); GetModuleFileNameA(NULL, exe, MAX_PATH);
    for (r = 0; r < 3; r++) for (h = "kecg"; *h; h++) {
        STARTUPINFOA si; PROCESS_INFORMATION pi; DWORD a[5] = {0}, st[4], t, code = 0; FILE *f; char w[40]; int left = 0;
        ZeroMemory(&si, sizeof si); si.cb = sizeof si; DeleteFileA("C:\\ALEND.TMP"); sprintf(cmd, "\"%s\" child %c C:\\ALEND.TMP %s", exe, *h, g_vxd);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("CreateProcess %lu\n", GetLastError()); return 1; }
        for (t = 0; t < 40 && WaitForSingleObject(pi.hProcess, 100); t++) if (*h != 'e' && t > 8) break;
        if ((f = fopen("C:\\ALEND.TMP", "r"))) { fscanf(f, "%lx %lx %lx %lx %lx", a, a + 1, a + 2, a + 3, a + 4); fclose(f); }
        if (*h == 'k' || *h == 'g') TerminateProcess(pi.hProcess, 0);
        if (*h != 'c') WaitForSingleObject(pi.hProcess, 10000);
        Sleep(200);
        for (i = 0; i < 4; i++) { st[i] = state(a[i]); if (st[i] != MEM_FREE) left++; }
        if (*h == 'c') { WaitForSingleObject(pi.hProcess, 10000); }
        GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        sprintf(w, "%c: %d of 4 left, exit %lu", *h, left, code); stats(d, w); if (left || !a[0]) bad++;
    }
    *(DWORD *)keep = 4711; i = p[0] == 4711; printf("own alias still works: %d\n", i); if (!i) bad++;
    CloseHandle(d); printf("own alias after closing the handle: %s\n", state(keep) == MEM_FREE ? "free" : "LEFT"); if (state(keep) != MEM_FREE) bad++;
    p[1] = 5; UnmapViewOfFile(p); CloseHandle(s);
    printf(bad ? "%d BAD\n" : "all good\n", bad); return bad;
}
