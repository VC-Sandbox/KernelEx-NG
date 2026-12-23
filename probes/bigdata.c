/* bigdata.c - BIGDATA.EXE out mb: a program file whose one resource (type "B7", name "CHROME.7Z") is mb megabytes, loaded the way
 * Google Chrome's setup.exe loads its uncompressed update package (LoadLibraryEx as data file | image resource), then read
 * through FindResource / LoadResource / LockResource, in order, at random, from two threads and by WriteFile. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
static FILE *t; static int bad;
static void ck(int ok, const char *n) { DWORD e = GetLastError(); fprintf(t, "%s %s (error %lu)\n", ok ? "PASS" : "FAIL", n, e); fflush(t); bad += !ok; }
static DWORD val(DWORD off) { return off * 2654435761UL ^ 0x5A5AA5A5UL; }          /* the DWORD at resource offset off */
static void room(const char *what, DWORD a, DWORD end)
{
    MEMORY_BASIC_INFORMATION m; DWORD fr = 0, big = 0;
    while (a < end && VirtualQuery((LPCVOID)a, &m, sizeof m)) {
        DWORD e = (DWORD)m.BaseAddress + (DWORD)m.RegionSize, sz = (e > end || e < a ? end : e) - a;
        if (m.State == MEM_FREE) { fr += sz; if (sz > big) big = sz; }
        if (e <= a) break;
        a = e;
    }
    fprintf(t, "     %s: free %lu MB, largest free block %lu MB\n", what, fr >> 20, big >> 20);
}
static BYTE *R; static DWORD N;
static DWORD WINAPI rnd(void *p)
{
    DWORD s = (DWORD)(ULONG_PTR)p, i, w = 0;
    for (i = 0; i < 3000; i++) { DWORD o; s = s * 1103515245UL + 12345; o = ((s >> 4) * 16UL) % (N / 4) * 4; if (*(DWORD *)(R + o) != val(o)) w++; }
    return w;
}
int main(int c, char **v)
{
    char f[] = "C:\\BIGDATA.BIN", g[] = "C:\\BIGDATA.OUT"; HANDLE h, m; DWORD mb = c > 2 ? atoi(v[2]) : 423, i, n, o, w, raw, t0; HMODULE d; HRSRC r; HGLOBAL l; void *q;
    static BYTE hd[1024]; DWORD *buf = (DWORD *)VirtualAlloc(NULL, 1 << 20, MEM_COMMIT, PAGE_READWRITE);
    IMAGE_DOS_HEADER *dos = (void *)hd; IMAGE_NT_HEADERS32 *nt = (void *)(hd + 64); IMAGE_SECTION_HEADER *s = (void *)(nt + 1); BYTE *x = hd + 512; WORD *u;
    t = fopen(v[1], "w"); N = mb << 20; raw = N + 512;
    dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 64; nt->Signature = IMAGE_NT_SIGNATURE; nt->FileHeader.Machine = 0x14C; nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.SizeOfOptionalHeader = sizeof nt->OptionalHeader; nt->FileHeader.Characteristics = 0x102; nt->OptionalHeader.Magic = 0x10B;
    nt->OptionalHeader.ImageBase = 0x400000; nt->OptionalHeader.SectionAlignment = 4096; nt->OptionalHeader.FileAlignment = 512; nt->OptionalHeader.MajorSubsystemVersion = 10;
    nt->OptionalHeader.MajorOperatingSystemVersion = 10; nt->OptionalHeader.SizeOfImage = 4096 + ((raw + 4095) & ~4095UL); nt->OptionalHeader.SizeOfHeaders = 512;
    nt->OptionalHeader.Subsystem = 2; nt->OptionalHeader.NumberOfRvaAndSizes = 16; nt->OptionalHeader.DataDirectory[2].VirtualAddress = 4096; nt->OptionalHeader.DataDirectory[2].Size = raw;
    memcpy(s->Name, ".rsrc", 5); s->Misc.VirtualSize = raw; s->VirtualAddress = 4096; s->SizeOfRawData = raw; s->PointerToRawData = 512; s->Characteristics = 0x40000040;
#define D(o, v) (*(DWORD *)(x + (o)) = (v))
#define W(o, v) (*(WORD *)(x + (o)) = (WORD)(v))
    W(12, 1); D(16, 0x80000100); D(20, 0x80000018);  W(0x18 + 12, 1); D(0x28, 0x80000110); D(0x2C, 0x80000030);  W(0x30 + 14, 1); D(0x40, 0x409); D(0x44, 0x48);
    D(0x48, 4096 + 512); D(0x4C, N);  W(0x100, 2); W(0x102, 'B'); W(0x104, '7'); W(0x110, 9); for (u = (WORD *)(x + 0x112), i = 0; i < 9; i++) u[i] = "CHROME.7Z"[i];
    room("shared area 80000000-C0000000", 0x80000000UL, 0xC0000000UL); room("own area 00400000-80000000", 0x400000, 0x80000000UL);
    h = CreateFileA(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, hd, 1024, &n, NULL); w = 0;
    for (o = 0; o < N; o += 1 << 20) { for (i = 0; i < 1 << 18; i++) buf[i] = val(o + i * 4); if (!WriteFile(h, buf, 1 << 20, &n, NULL) || n != 1 << 20) w++; }
    CloseHandle(h); ck(!w, "test file written");
    h = CreateFileA(f, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL); m = CreateFileMappingA(h, NULL, PAGE_READONLY, 0, 0, NULL); SetLastError(0);
    q = MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0); fprintf(t, "     whole-file MapViewOfFile: %p (error %lu)\n", q, GetLastError()); if (q) UnmapViewOfFile(q); CloseHandle(m); CloseHandle(h);
    q = VirtualAlloc(NULL, raw, MEM_RESERVE, PAGE_NOACCESS); fprintf(t, "     private reserve of the same size: %p (error %lu)\n", q, GetLastError()); if (q) VirtualFree(q, 0, MEM_RELEASE);
    SetLastError(0); d = LoadLibraryExW(L"C:\\BIGDATA.BIN", NULL, 0x22); ck(d != NULL, "LoadLibraryExW(file, 0x22)"); if (!d) goto end;
    r = FindResourceW(d, L"CHROME.7Z", L"B7"); ck(r != NULL, "FindResourceW"); if (!r) goto end;
    ck(SizeofResource(d, r) == N, "SizeofResource"); l = LoadResource(d, r); ck(l != NULL, "LoadResource"); R = LockResource(l); ck(R != NULL, "LockResource"); if (!R) goto end;
    t0 = GetTickCount(); for (w = 0, o = 0; o < N; o += 4) if (*(DWORD *)(R + o) != val(o)) w++;
    ck(!w, "every DWORD read in order"); fprintf(t, "     %lu ms\n", GetTickCount() - t0);
    {   HANDLE z[2]; DWORD id, e0, e1; z[0] = CreateThread(NULL, 0, rnd, (void *)77, 0, &id); z[1] = CreateThread(NULL, 0, rnd, (void *)991, 0, &id);
        WaitForMultipleObjects(2, z, TRUE, 600000); GetExitCodeThread(z[0], &e0); GetExitCodeThread(z[1], &e1); ck(!e0 && !e1, "random reads from two threads"); }
    h = CreateFileA(g, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL); o = N > (200UL << 20) ? 200UL << 20 : N; SetLastError(0);
    ck(WriteFile(h, R + 12, o - 12, &n, NULL) && n == o - 12, "WriteFile from the resource, 200 MB in one call");
    SetFilePointer(h, 0, NULL, FILE_BEGIN); for (w = 0, i = 12; i + (1 << 20) <= o; i += 1 << 20) { DWORD k; ReadFile(h, buf, 1 << 20, &n, NULL); for (k = 0; k < 1 << 18; k++) if (buf[k] != val(i + k * 4)) w++; }
    ck(!w, "what it wrote is right"); CloseHandle(h);
    ck(FreeLibrary(d), "FreeLibrary"); room("own area after FreeLibrary", 0x400000, 0x80000000UL); ck(DeleteFileA(f), "file can be deleted afterwards");
end: DeleteFileA(f); fprintf(t, "failed %d\n", bad); fclose(t); return bad;
}
