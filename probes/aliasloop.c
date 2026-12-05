/* aliasloop.c - ALIASLOOP.EXE count [pages] [mode]: makes and removes KEXALIAS.VXD second views of one shared
 * section `count` times, the way kexnt does for a program that maps a section twice (ngen does this hundreds of
 * times). mode 0: pagefile section, 1: file-backed section (C:\ALIASLP.DAT), 2: the section is unmapped and closed
 * while its alias lives (then unaliased), 3: like 2 but the alias is never removed (a process that dies), 4/5: file-backed 0x1C200-byte
 * section, read-only/read-write, `pages` pages read and aliased, 6/7: CreateFileMapping of this
 * program with SEC_IMAGE (pages != 0) or without, closed unmapped (6) or after a view (7), 8: SEC_IMAGE (pages bit 0) and plain read-only mapping of the
 * same file, the plain one closed first (bit 1: last), 9: print KEXALIAS' DDB address,
 * 11: mode 10's steps one by one, timed (pages bits: second mapping, view, keep loaded,
 * exit right after LoadLibrary, 32: no LoadLibrary, 64: close before unmap,
 * 128: one shared name; 16 = none),
 * 10: the ngen sequence with C:\ALIASTNY.DLL (aliastiny.c) loaded as a module (pages bit 0: SEC_IMAGE). Used with the harness' VMM memory-object
 * table check to see whether one alias/unalias cycle changes the table's free count. A plain Windows 9x program. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv)
{
    int count = argc > 1 ? atoi(argv[1]) : 1000, pages = argc > 2 ? atoi(argv[2]) : 4, mode = argc > 3 ? atoi(argv[3]) : 0, i, ok = 0;
    DWORD sz = (DWORD)pages * 4096, in[4], out[2], got, v = 0;
    HANDLE f = INVALID_HANDLE_VALUE, m, d; BYTE *p;
    d = CreateFileA("\\\\.\\C:\\WINDOWS\\KERNELEX\\KEXALIAS.VXD", 0, 0, NULL, 0, 0, NULL);
    if (d == INVALID_HANDLE_VALUE) { printf("no VxD %lu\n", GetLastError()); return 1; }
    DeviceIoControl(d, 3, NULL, 0, &v, 4, &got, NULL);
    if (mode == 9) {   /* where is KEXALIAS' DDB (VxD list, IOCTL 5) */
        static DWORD l[1 + 512 * 6]; DWORD k;
        if (DeviceIoControl(d, 5, NULL, 0, l, sizeof(l), &got, NULL))
            for (k = 0; k < l[0]; k++) if (!memcmp(&l[1 + k * 6 + 1], "KEXALIAS", 8)) printf("KEXALIAS DDB %08lx control %08lx\n", l[1 + k * 6], l[1 + k * 6 + 3]);
        return 0;
    }
    if (mode == 1) {
        f = CreateFileA("C:\\ALIASLP.DAT", GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        SetFilePointer(f, sz, NULL, FILE_BEGIN); SetEndOfFile(f);
    }
    m = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, sz, NULL);
    p = m ? (BYTE *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    if (!p) { printf("map failed %lu\n", GetLastError()); return 1; }
    for (i = 0; i < pages; i++) p[i * 4096] = (BYTE)i;
    if (mode == 11) {   /* one round of mode 10's steps, 3 s apart, each step timed (which step frees twice);
                         * pages bit 0: second mapping, bit 1: view of the first, bit 2: keep the DLL loaded,
                         * bit 3: exit right after LoadLibrary (handles and view left to Windows), bit 5: no LoadLibrary, bit 6: close the mappings
                         * before unmapping the view, bit 7: both mappings get the same name; 16 = no bits */
        SYSTEMTIME t; HANDLE ff, m1, m2 = NULL; HMODULE dl; BYTE *v = NULL;
#define STEP(s) do { GetLocalTime(&t); printf("%02d:%02d:%02d %s\n", t.wHour, t.wMinute, t.wSecond, s); fflush(stdout); Sleep(3000); } while (0)
        ff = CreateFileA("C:\\ALIASTNY.DLL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        m1 = CreateFileMappingA(ff, NULL, PAGE_READONLY, 0, 0, (pages & 128) ? "AliasLoopShared" : NULL); STEP("mapping 1");
        if (pages & 1) { m2 = CreateFileMappingA(ff, NULL, PAGE_READONLY, 0, 0, (pages & 128) ? "AliasLoopShared" : NULL); STEP("mapping 2"); }
        if (pages & 2) { v = (BYTE *)MapViewOfFile(m1, FILE_MAP_READ, 0, 0, 0); STEP("view of 1"); }
        dl = (pages & 32) ? NULL : LoadLibraryA("C:\\ALIASTNY.DLL"); printf("module %p\n", (void *)dl); if (!(pages & 32)) STEP("LoadLibrary");
        if (pages & 8) { STEP("exit, the rest left to Windows"); return 0; }
        if (v && !(pages & 64)) { UnmapViewOfFile(v); STEP("unmap view"); }
        CloseHandle(m1); STEP("close mapping 1");
        if (m2) { CloseHandle(m2); STEP("close mapping 2"); }
        if (v && (pages & 64)) { UnmapViewOfFile(v); STEP("unmap view"); }
        CloseHandle(ff); STEP("close file");
        if (dl && !(pages & 4)) { FreeLibrary(dl); STEP("FreeLibrary"); }
        return 0;
    }
    if (mode == 10) {   /* the ngen sequence: SEC_IMAGE mapping (pages bit 0) + plain read-only mapping with a view of
                         * C:\ALIASTNY.DLL, the DLL loaded as a module, view unmapped, plain mapping closed, image mapping
                         * closed, DLL freed */
        for (i = 0; i < count; i++) {
            HANDLE ff = CreateFileA("C:\\ALIASTNY.DLL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            HANDLE mi = CreateFileMappingA(ff, NULL, PAGE_READONLY | (pages & 1 ? SEC_IMAGE : 0), 0, 0, NULL);
            HANDLE mp = CreateFileMappingA(ff, NULL, PAGE_READONLY, 0, 0, NULL); HMODULE dl;
            if (!mi || !mp) { printf("CreateFileMapping failed %lu\n", GetLastError()); break; }
            p = (BYTE *)MapViewOfFile(mp, FILE_MAP_READ, 0, 0, 0);
            dl = LoadLibraryA("C:\\ALIASTNY.DLL");
            if (!dl) { printf("LoadLibrary failed %lu\n", GetLastError()); break; }
            if (p) UnmapViewOfFile(p);
            CloseHandle(mp); CloseHandle(mi); CloseHandle(ff);
            if (!(pages & 2)) FreeLibrary(dl);          /* bit 1: keep the DLL loaded (as the CLR does) */
            ok++;
        }
        printf("mode %d: %d\n", mode, ok); return 0;
    }
    if (mode == 8) {   /* the .NET 4 pattern: SEC_IMAGE mapping + plain read-only mapping of the same file, plain one closed first */
        for (i = 0; i < count; i++) {
            HANDLE ff = CreateFileA("C:\\ALIASLOOP.EXE", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            HANDLE mi = CreateFileMappingA(ff, NULL, PAGE_READONLY | (pages & 1 ? SEC_IMAGE : 0), 0, 0, NULL);
            HANDLE mp = CreateFileMappingA(ff, NULL, PAGE_READONLY, 0, 0, NULL);
            if (!mi || !mp) { printf("CreateFileMapping failed %lu\n", GetLastError()); break; }
            if (pages & 2) { CloseHandle(mi); CloseHandle(mp); } else { CloseHandle(mp); CloseHandle(mi); }
            CloseHandle(ff); ok++;
        }
        printf("mode %d: %d\n", mode, ok); return 0;
    }
    if (mode == 6 || mode == 7) {   /* CreateFileMapping(SEC_IMAGE) of this program, closed unmapped (6) or after a view (7) */
        for (i = 0; i < count; i++) {
            HANDLE ff = CreateFileA("C:\\ALIASLOOP.EXE", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            m = CreateFileMappingA(ff, NULL, PAGE_READONLY | (pages ? SEC_IMAGE : 0), 0, 0, NULL);
            if (!m) { printf("CreateFileMapping failed %lu\n", GetLastError()); break; }
            if (mode == 7) { p = (BYTE *)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0); if (p) UnmapViewOfFile(p); }
            CloseHandle(m); CloseHandle(ff); ok++;
        }
        printf("mode %d: %d\n", mode, ok); return 0;
    }
    if (mode == 4 || mode == 5) {   /* file-backed, odd size (0x1C200), read-only (4) or read/write (5), first `pages` pages read */
        static BYTE buf[0x1C200]; HANDLE ff; DWORD w;
        ff = CreateFileA("C:\\ALIASLP4.DAT", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, 0, NULL);
        for (i = 0; i < (int)sizeof(buf); i++) buf[i] = (BYTE)(i * 7 + 1);
        WriteFile(ff, buf, sizeof(buf), &w, NULL); CloseHandle(ff);
        for (i = 0; i < count; i++) {
            ff = CreateFileA("C:\\ALIASLP4.DAT", mode == 4 ? GENERIC_READ : GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
            m = CreateFileMappingA(ff, NULL, mode == 4 ? PAGE_READONLY : PAGE_READWRITE, 0, 0, NULL);
            p = m ? (BYTE *)MapViewOfFile(m, mode == 4 ? FILE_MAP_READ : FILE_MAP_WRITE, 0, 0, 0) : NULL;
            if (!p) { printf("map failed %lu\n", GetLastError()); break; }
            { int k; volatile BYTE x; for (k = 0; k < pages; k++) x = p[k * 4096]; (void)x; }
            in[0] = (DWORD)(ULONG_PTR)p; in[1] = (DWORD)pages * 4096; out[0] = out[1] = 0;
            if (!DeviceIoControl(d, 1, in, 8, out, 8, &got, NULL) || !out[0]) { printf("alias failed at %d: %lu\n", i, GetLastError()); break; }
            in[0] = out[0]; in[1] = (DWORD)(ULONG_PTR)p; in[2] = (DWORD)pages * 4096; in[3] = out[1];
            DeviceIoControl(d, 2, in, 16, out, 8, &got, NULL);
            UnmapViewOfFile(p); CloseHandle(m); CloseHandle(ff); ok++;
        }
        printf("mode %d: %d\n", mode, ok); return 0;
    }
    if (mode >= 2) {
        for (i = 0; i < count; i++) {
            m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sz, NULL);
            p = (BYTE *)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0); if (!p) break;
            { int k; for (k = 0; k < pages; k++) p[k * 4096] = 1; }
            in[0] = (DWORD)(ULONG_PTR)p; in[1] = sz; out[0] = out[1] = 0;
            if (!DeviceIoControl(d, 1, in, 8, out, 8, &got, NULL) || !out[0]) { printf("alias failed at %d\n", i); break; }
            UnmapViewOfFile(p); CloseHandle(m);
            if (mode == 2) { in[0] = out[0]; in[1] = (DWORD)(ULONG_PTR)p; in[2] = sz; in[3] = out[1]; DeviceIoControl(d, 2, in, 16, out, 8, &got, NULL); }
            ok++;
        }
        printf("mode %d: %d\n", mode, ok); return 0;
    }
    for (i = 0; i < count; i++) {
        in[0] = (DWORD)(ULONG_PTR)p; in[1] = sz; out[0] = out[1] = 0;
        if (!DeviceIoControl(d, 1, in, 8, out, 8, &got, NULL) || !out[0]) { printf("alias failed at %d: %lu\n", i, GetLastError()); break; }
        ((BYTE *)(ULONG_PTR)out[0])[0]++;
        in[0] = out[0]; in[1] = (DWORD)(ULONG_PTR)p; in[2] = sz; in[3] = out[1];
        if (DeviceIoControl(d, 2, in, 16, out, 8, &got, NULL)) ok++;
    }
    printf("VxD %lu: %d cycles of %d pages, mode %d\n", v, ok, pages, mode);
    UnmapViewOfFile(p); CloseHandle(m); if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    return 0;
}
