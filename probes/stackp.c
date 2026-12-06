/* stackp.c - STACKP.EXE [deep]: how far a thread's stack really goes on Windows 98.
 * Prints the TIB stack base, the stack region's AllocationBase (what Mozilla's GetWindowsStackSize uses) and the
 * region layout. "deep" recurses in a child process, recording its lowest ESP in shared memory (no calls), until the
 * stack fault ends it ("thread": the same on a CreateThread stack of 1 MB); the parent then prints how many bytes above AllocationBase the last good ESP was.
 * Build with the EXE's stack reserve of the program in question (Pale Moon: 0x180000). */
#include <windows.h>
#include <stdio.h>
#include <string.h>

static HANDLE g_log; static volatile DWORD *g_min;    /* shared: [0] AllocationBase, [1] lowest ESP reached */
static DWORD __attribute__((noinline)) rec(DWORD n)
{
    volatile char pad[256]; DWORD esp;
    __asm__ volatile("movl %%esp, %0" : "=r"(esp));
    pad[0] = (char)n; pad[255] = (char)n;
    g_min[1] = esp;
    return rec(n + 1) + pad[128];
}

static DWORD WINAPI thr(LPVOID x)
{
    MEMORY_BASIC_INFORMATION m; (void)x;
    VirtualQuery(&m, &m, sizeof(m)); g_min[0] = (DWORD)m.AllocationBase;
    return rec(0);
}

int main(int argc, char **argv)
{
    NT_TIB *tib; MEMORY_BASIC_INFORMATION m; DWORD base, alloc, a;
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(tib));
    VirtualQuery(&m, &m, sizeof(m));
    base = (DWORD)tib->StackBase; alloc = (DWORD)m.AllocationBase;
    if (argc > 1 && !strcmp(argv[1], "child")) {
        HANDLE mh = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "STACKP.MIN");
        g_min = (volatile DWORD *)MapViewOfFile(mh, FILE_MAP_ALL_ACCESS, 0, 0, 8);
        g_min[0] = alloc;
        SetErrorMode(SEM_NOGPFAULTERRORBOX);
        if (argc > 2) { HANDLE t = CreateThread(NULL, 0x100000, thr, NULL, 0, NULL); WaitForSingleObject(t, INFINITE); return 0; }
        return (int)rec(0);
    }
    printf("TIB StackBase %08lx StackLimit %08lx; region AllocationBase %08lx -> size %lu KB (Mozilla quota = size - 40 KB)\n",
           base, (DWORD)tib->StackLimit, alloc, (base - alloc) / 1024);
    for (a = alloc; a < base; a += m.RegionSize) {
        if (!VirtualQuery((void *)a, &m, sizeof(m)) || !m.RegionSize) break;
        printf("  %08lx +%6lu KB state %05lx protect %03lx\n", a, m.RegionSize / 1024, m.State, m.Protect);
    }
    if (argc > 1 && (!strcmp(argv[1], "deep") || !strcmp(argv[1], "thread"))) {
        STARTUPINFOA si; PROCESS_INFORMATION pi; char cmd[MAX_PATH + 16]; DWORD ec, calloc = 0, lastesp = 0;
        HANDLE mh = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, "STACKP.MIN");
        volatile DWORD *sh = (volatile DWORD *)MapViewOfFile(mh, FILE_MAP_ALL_ACCESS, 0, 0, 8);
        GetModuleFileNameA(NULL, cmd, MAX_PATH); lstrcatA(cmd, strcmp(argv[1], "thread") ? " child" : " child thread");
        memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { printf("CreateProcess %lu\n", GetLastError()); return 1; }
        WaitForSingleObject(pi.hProcess, 60000); GetExitCodeProcess(pi.hProcess, &ec);
        calloc = sh[0]; lastesp = sh[1];
        printf("child: exit %08lx, stack region %08lx, deepest ESP logged %08lx = %lu KB above AllocationBase\n",
               ec, calloc, lastesp, lastesp > calloc ? (lastesp - calloc) / 1024 : 0);
        printf("  (exactly %lu bytes above AllocationBase)\n", lastesp - calloc);
    }
    return 0;
}
