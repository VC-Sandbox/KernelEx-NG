/* pagelock.c - PAGELOCK.EXE out seconds [flags] [MB of memory] [MB of file]: does Windows 98 stand still when memory is short, files are read through the disk cache and threads are made all the time?
 * Seen three times with browsers (2026-12-24, 2026-12-29), memory images: a thread that needs kernel memory (new thread) waits for the disk with VMM's lock for the system area held (c00171dc);
 * the disk read it waits for runs as an event on another thread and calls _LinPageLock for a block of the disk cache, which wants the same lock. Plain Windows 98 calls only: needs no KernelEx.
 * flags: 1 readers (sequential, 64 KB), 2 thread makers, 4 memory (more than there is, written over and over), 8 threads that only wait (events run on them), 16 pages of a big DLL touched at random,
 *        32 more and more threads that stay alive (up to 700), then all of them end, again and again (with 64: up to 3000, once, slowly, and the memory is hardly touched again, so that the disk is free for page-ins): NTKERN's store for thread objects has to grow, and that wants both paging permits with VMM's lock held.
 * The file gets a line every second; if Windows stops, the last line says when. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef DLL
__asm__(".section .rdata,\"dr\"\n.globl _blob\n_blob:\n.incbin \"blob.bin\"\n.section .drectve,\"yn\"\n.ascii \" -export:blob,data\"\n.text\n");
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID p) { return TRUE; }
#else
static char g_note[80]; static volatile LONG stop, made, read_mb, touched, waits, mapped; static int fl, mb, fmb; static char big[MAX_PATH] = "C:\\PLBIG.DAT";
static DWORD WINAPI reader(LPVOID p)
{
    static char b[4][65536]; int k = (int)(INT_PTR)p; DWORD n, i = 0;
    while (!stop) { HANDLE f = CreateFileA(big, GENERIC_READ, FILE_SHARE_READ, 0, OPEN_EXISTING, 0, 0); if (f == INVALID_HANDLE_VALUE) { Sleep(100); continue; }
        SetFilePointer(f, k * 61 * 1048576, 0, FILE_BEGIN); while (!stop && ReadFile(f, b[k], 65536, &n, 0) && n) if (!(++i & 15)) InterlockedIncrement(&read_mb); CloseHandle(f); }
    return 0;
}
static DWORD WINAPI nothing(LPVOID p) { volatile char x[8192]; x[0] = 1; return x[0]; }
static DWORD WINAPI maker(LPVOID p) { while (!stop) { HANDLE h[24]; DWORD id; int i, n = 0; for (i = 0; i < 24; i++) if ((h[n] = CreateThread(0, 0, nothing, 0, 0, &id))) n++; if (n) WaitForMultipleObjects(n, h, 1, 20000); for (i = 0; i < n; i++) CloseHandle(h[i]); made += n; } return 0; }
static volatile LONG grown; 
static DWORD WINAPI parked(LPVOID p) { WaitForSingleObject((HANDLE)p, INFINITE); return 0; }
static DWORD WINAPI grower(LPVOID p)
{
    static HANDLE h[3000]; int max = fl & 64 ? 3000 : 700; while (!stop) { DWORD id; int i, n = 0; HANDLE go = CreateEventA(0, 1, 0, 0);
        for (i = 0; i < max && !stop; i++) { if ((h[n] = CreateThread(0, 0, parked, go, 0, &id))) n++; else Sleep(5); InterlockedIncrement(&grown); if (fl & 64) Sleep(20); else if (!(i & 7)) Sleep(1); }
        while ((fl & 64) && !stop) Sleep(100);
        SetEvent(go); for (i = 0; i < n; i++) { WaitForSingleObject(h[i], 20000); CloseHandle(h[i]); } CloseHandle(go); }
    return 0;
}
static char *g_c[256]; static int g_n;
static void fill(void) { DWORD k; int i; for (i = 0; i < mb / 16 && i < 256; i++) if ((g_c[g_n] = VirtualAlloc(0, 16 << 20, MEM_COMMIT, PAGE_READWRITE))) { for (k = 0; k < (16 << 20); k += 4096) g_c[g_n][k] = 1; g_n++; touched += 16; } }
static DWORD WINAPI hog(LPVOID p)      /* writes 1 MB, then gives way for a moment: without that it starved the owner of VMM's lock, a standstill of its own */
{
    int i, r = 1; DWORD k; while (!stop && g_n) for (r++, i = 0; i < g_n && !stop; i++) for (k = 0; k < (16 << 20) && !stop; k += 4096) { g_c[i][k] = (char)r; if (!((k + 4096) & 0xFFFFF)) { touched++; Sleep(fl & 64 ? 40 : touched & 7 ? 0 : 1); } } return 0;
}
static DWORD WINAPI waiter(LPVOID p) { HANDLE e = CreateEventA(0, 0, 0, 0); while (!stop) { WaitForSingleObject(e, 20); InterlockedIncrement(&waits); } return 0; }
static DWORD WINAPI mapper(LPVOID p)      /* pages of a big DLL (PLBIG.DLL: -DDLL with 120 MB of data), thrown away when memory is short and read from the file again */
{
    HMODULE d = LoadLibraryA("C:\\PLBIG.DLL"); volatile const char *v = d ? (void *)GetProcAddress(d, "blob") : 0; DWORD x = 12345 + 777 * (DWORD)(INT_PTR)p, sum = 0;
    if (!v) wsprintfA(g_note, "no DLL: error %lu", GetLastError());
    while (!stop && v) { x = x * 1103515245 + 12345; sum += v[((x >> 8) % (120 << 8)) << 12]; if (!(InterlockedIncrement(&mapped) & 7) && !(fl & 64)) Sleep(1); }     /* slowly: the pages have to get cold */
    return sum;
}
static PROCESS_INFORMATION g_kid[2];
int main(int c, char **v)
{
    const char *out = c > 1 ? v[1] : "C:\\PL.TXT"; int secs = c > 2 ? atoi(v[2]) : 60, i; DWORD id, n; FILE *o; MEMORYSTATUS m = { sizeof m }; HANDLE f; static char z[65536];
    if (!strcmp(out, "hog")) { mb = secs; fl = c > 3 ? atoi(v[3]) : 4; fill(); hog(0); return 0; }     /* child: memory only, ended by the parent */
    fl = c > 3 ? atoi(v[3]) : 31; mb = c > 4 ? atoi(v[4]) : 1600; fmb = c > 5 ? atoi(v[5]) : 700; DeleteFileA(out); SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    f = CreateFileA(big, GENERIC_READ | GENERIC_WRITE, 0, 0, OPEN_ALWAYS, 0, 0); if (GetFileSize(f, 0) != (DWORD)fmb << 20) for (i = 0; i < fmb * 16; i++) { z[0] = (char)i; WriteFile(f, z, 65536, &n, 0); } CloseHandle(f);
    if (secs == 0) return 0;                                              /* only make the file */
    if (fl & 4) for (i = 0; i < 2; i++) { STARTUPINFOA si = { sizeof si }; char me[MAX_PATH], cl[MAX_PATH + 40]; GetModuleFileNameA(0, me, MAX_PATH); wsprintfA(cl, "\"%s\" hog %d %d", me, mb / 2, fl); CreateProcessA(me, cl, 0, 0, 0, 0, 0, 0, &si, &g_kid[i]); }
    if (fl & 4) Sleep(12000);
    if (fl & 1) for (i = 0; i < 4; i++) CreateThread(0, 0, reader, (LPVOID)(INT_PTR)i, 0, &id); if (fl & 2) for (i = 0; i < 2; i++) CreateThread(0, 0, maker, 0, 0, &id);
    if (fl & 8) for (i = 0; i < 24; i++) CreateThread(0, 0, waiter, 0, 0, &id); if (fl & 16) for (i = 0; i < 12; i++) CreateThread(0, 0, mapper, (LPVOID)(INT_PTR)i, 0, &id);
    if (fl & 32) CreateThread(0, 0, grower, 0, 0, &id);
    for (i = 0; i < secs; i++) { Sleep(1000); GlobalMemoryStatus(&m); if (!(o = fopen(out, "a"))) continue; fprintf(o, "%3d s: threads made %ld, read %ld MB, memory written %ld MB, waits %ld, mapped %ld, kept threads %ld, free %lu MB %s\n", i + 1, made, read_mb, touched, waits, mapped, grown, m.dwAvailPhys >> 20, g_note); fclose(o); }
    stop = 1; for (i = 0; i < 2; i++) if (g_kid[i].hProcess) TerminateProcess(g_kid[i].hProcess, 0); Sleep(1500); for (i = 0; i < 50 && !(o = fopen(out, "a")); i++) Sleep(100); if (o) { fprintf(o, "end\n"); fclose(o); } TerminateProcess(GetCurrentProcess(), 0); return 0;
}
#endif
