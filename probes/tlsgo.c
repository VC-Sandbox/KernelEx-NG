/* tlsgo.c - Go's runtime takes one TLS slot and, below 64, writes to fs:[0E10h + 4 * slot] itself (NT: TEB.TlsSlots); from 64 up it uses
 * fs:[14h], which is free for programs on Windows 98 too. Windows 98's thread block ends long before 0E10h, but its fs segment does not:
 * the write lands in other data of KERNEL32's shared heap. This program looks like Go's to KernelEx-NG (imports, a write to fs:[34h]).
 * Prints the slot it gets (must be 64 or more), the segment's limit, and what fs:[0E10h] is.  usage: TLSGO <log>   exit code: 0 good
 * i686-w64-mingw32-gcc -O1 -o TLSGO.EXE tlsgo.c -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0 */
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <stdio.h>
void looks(void); __asm__(".text\n.globl _looks\n_looks:\n\tmovl $0, %fs:0x34\n\tret\n\tjmp *%esi\n");
int main(int argc, char **argv)
{
    FILE *o; DWORD s = TlsAlloc(), base, limit = 0; WORD fs;
    if (argc < 2 || !(o = fopen(argv[1], "w"))) return 99;
    if (argc > 9) { CreateIoCompletionPort(0, 0, 0, 0); SetWaitableTimer(0, 0, 0, 0, 0, 0); looks(); }
    __asm__ volatile("movl %%fs:0x18, %0" : "=r"(base)); __asm__ volatile("movw %%fs, %0" : "=r"(fs)); __asm__ volatile("lsl %1, %0" : "=r"(limit) : "r"((DWORD)fs));
    fprintf(o, "%s  slot %lu, thread block %08lx, limit of fs %lx, fs:[14h] %08lx\n", s >= 64 ? "ok  " : "FAIL", s, base, limit, *(DWORD *)(ULONG_PTR)(base + 0x14));
    fclose(o); return s < 64;
}
