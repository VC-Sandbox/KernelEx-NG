/* xdup.c - XDUP.EXE file children [mode]: the parent opens `file` with an inheritable handle and starts `children`
 * copies of itself that each map THAT handle read-only (unnamed) with one view and exit - as Google Chrome's renderers
 * map the font files the browser hands them (sandbox handle sharing). mode 1: the parent maps the file too; 2: the
 * children get the parent's inheritable MAPPING handle and only make views (needs 1); 4: the parent makes no view;
 * 8: the parent closes its mapping before starting the children; 16: the children open the file again by name and map
 * their own handle (the inherited one stays open, unused). The parent
 * closes its handle after the children ended. With the harness' VMM memory-object check (vmmslots.py): does Windows 98
 * free a memory-object slot twice? Built as a Windows 4.0 program kexnt stays out (XDUP.EXE); as 6.0 kexnt handles it
 * (XDUPM.EXE). */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "/child")) {
        HANDLE f = (HANDLE)(ULONG_PTR)strtoul(argv[2], NULL, 16), m;
        if (argc > 4 && argv[3][0] == 'p') f = CreateFileA(argv[4], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        m = (argc > 3 && argv[3][0] == 'm') ? f : CreateFileMappingA(f, NULL, PAGE_READONLY, 0, 0, NULL);
        volatile BYTE x = 0; BYTE *v = m ? (BYTE *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0) : NULL;
        if (v) x = v[0] ^ v[4096];
        Sleep(1500);
        return m ? (v ? 0 : 4) : 3;
    } else {
        SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE }; HANDLE f, pm = NULL, hs[16]; int n = argc > 2 ? atoi(argv[2]) : 2, mode = argc > 3 ? atoi(argv[3]) : 0, i, k = 0;
        char me[MAX_PATH], cmd[MAX_PATH + 64]; STARTUPINFOA si; PROCESS_INFORMATION pi; BYTE *pv = NULL;
        if (argc < 2) return 1;
        f = CreateFileA(argv[1], GENERIC_READ, FILE_SHARE_READ, &sa, OPEN_EXISTING, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) return 2;
        if (mode & 1) { pm = CreateFileMappingA(f, (mode & 2) ? &sa : NULL, PAGE_READONLY, 0, 0, NULL); if (pm && !(mode & 4)) pv = (BYTE *)MapViewOfFile(pm, FILE_MAP_READ, 0, 0, 0); }
        if (mode & 8) { if (pv) UnmapViewOfFile(pv); pv = NULL; if (pm) CloseHandle(pm); pm = NULL; }
        GetModuleFileNameA(NULL, me, MAX_PATH);
        if (n > 16) n = 16;
        for (i = 0; i < n; i++) {
            memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
            if ((mode & 2) && pm) sprintf(cmd, "\"%s\" /child %lx m", me, (unsigned long)(ULONG_PTR)pm);
            else if (mode & 16) sprintf(cmd, "\"%s\" /child %lx p %s", me, (unsigned long)(ULONG_PTR)f, argv[1]);
            else sprintf(cmd, "\"%s\" /child %lx", me, (unsigned long)(ULONG_PTR)f);
            if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { CloseHandle(pi.hThread); hs[k++] = pi.hProcess; }
        }
        WaitForMultipleObjects(k, hs, TRUE, 20000);
        for (i = 0; i < k; i++) CloseHandle(hs[i]);
        if (pv) UnmapViewOfFile(pv);
        if (pm) CloseHandle(pm);
        CloseHandle(f);
        return 0;
    }
}
