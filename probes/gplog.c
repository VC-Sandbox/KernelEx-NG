/*
 * gplog.c - GPLOG.EXE: Windows 9x test probe. Logs the hardware exception frame of every #GP (vector 0Dh) and #SS
 * (0Ch) that does not come from V86 mode, BEFORE Windows handles it, without a debugger.
 *
 * A small ring-0 stub is copied into a shared memory-mapped view (shared arena, visible in every process) and the IDT
 * gates 0Ch/0Dh are pointed at it (the IDT is writable from ring 3 on Windows 9x; selector 28h = VMM flat code). The
 * stub saves registers, appends {error code, EIP, CS, EFLAGS, ESP, SS, DS, ES, FS, GS, vector, ring-0 ESP} to a ring
 * buffer of 1024 entries in the same view (all writes SS-relative: SS is VMM's flat 30h on entry), restores
 * registers and jumps to the original handler. GPLOG then sleeps; the log is read from a memory dump (it starts with
 * the magic "GPLOG-RING-v1", its linear address is written to C:\GPLOG.TXT) or printed by "GPLOG dump".
 *
 *   GPLOG            install and stay resident (do not close it: the view must stay mapped)
 *   GPLOG retry      same, and retry #GP(0) from flat ring-3 code (CS 0167) up to twice per EIP (spurious-#GP test)
 *   GPLOG dump       (from another process) print the ring buffer of a running GPLOG
 * Windows 9x only. Test machines only: a mistake here crashes Windows.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define VIEW_SIZE 0x10000
#define LOG_OFF   0x1000           /* ring buffer: header 64 bytes, then 1024 entries of 48 bytes */
#define ENTRIES   1024
#define ENTRY_SZ  48
#define FLAT_OFF  (LOG_OFF + 64 + ENTRIES * ENTRY_SZ)   /* 0xD040: sticky first-200 flat ring-3 faults */
#define FLAT_MAX  200

/* Stub template. Two copies are made (one per vector); the placeholders 0x11111111 (log base, absolute),
 * 0x22222222 (address of the dword holding the original handler offset) and 0x33 (vector number) are patched. */
extern unsigned char stub_start[], stub_end[];
__asm__(".text\n.globl _stub_start\n.globl _stub_end\n_stub_start:\n"
        "  pushal\n"                                   /* 32 bytes; hardware frame at 32(%esp) */
        "  movl $0x11111111, %ebx\n"                   /* log header (ss: flat) */
        "  movl 44(%esp), %eax\n"                      /* EFLAGS */
        "  testl $0x20000, %eax\n  jnz 9f\n"           /* V86: not logged */
        "  movl %ss:(%ebx), %edx\n"                    /* entry index */
        "  incl %ss:(%ebx)\n"
        "  andl $1023, %edx\n"
        "  imull $48, %edx, %edx\n"
        "  leal 64(%ebx,%edx), %edi\n"
        "  movl 32(%esp), %eax\n  movl %eax, %ss:0(%edi)\n"     /* error code */
        "  movl 36(%esp), %eax\n  movl %eax, %ss:4(%edi)\n"     /* EIP */
        "  movl 40(%esp), %eax\n  movl %eax, %ss:8(%edi)\n"     /* CS */
        "  movl 44(%esp), %eax\n  movl %eax, %ss:12(%edi)\n"    /* EFLAGS */
        "  testb $3, 40(%esp)\n  jz 1f\n"
        "  movl 48(%esp), %eax\n  movl %eax, %ss:16(%edi)\n"    /* ring 3: ESP */
        "  movl 52(%esp), %eax\n  movl %eax, %ss:20(%edi)\n"    /*         SS  */
        "  jmp 2f\n"
        "1: leal 48(%esp), %eax\n  movl %eax, %ss:16(%edi)\n  movl $0, %ss:20(%edi)\n"  /* ring 0: ESP after frame */
        "2: movw %ds, %ax\n  movw %ax, %ss:24(%edi)\n  movw %es, %ax\n  movw %ax, %ss:26(%edi)\n"
        "  movw %fs, %ax\n  movw %ax, %ss:28(%edi)\n  movw %gs, %ax\n  movw %ax, %ss:30(%edi)\n"
        "  movl $0x33333333, %ss:32(%edi)\n"           /* vector (patched) */
        "  movl %esp, %ss:36(%edi)\n"                  /* ring-0 ESP at the stub (after pushal) */
        "  movl 12(%esp), %eax\n  movl %eax, %ss:40(%edi)\n"    /* EBP at fault time (pushal slot) */
        "  rdtsc\n  movl %eax, %ss:44(%edi)\n"         /* TSC low (Pentium+) */
        /* sticky copy: the first FLAT_MAX faults from flat ring-3 code (CS 0167) are also kept at FLAT_OFF (never
         * overwritten; header +20 = count), so an early fault survives a ring full of 16-bit #GP noise */
        "  cmpw $0x167, 40(%esp)\n  jne 5f\n"
        "  movl %ss:20(%ebx), %ecx\n  cmpl $200, %ecx\n  jae 5f\n"
        "  incl %ss:20(%ebx)\n"
        "  imull $48, %ecx, %ecx\n"
        "  leal 0xC040(%ebx,%ecx), %esi\n"
        "  xorl %ecx, %ecx\n"
        "6: movl %ss:(%edi,%ecx,4), %eax\n  movl %eax, %ss:(%esi,%ecx,4)\n  incl %ecx\n  cmpl $12, %ecx\n  jb 6b\n"
        "5:\n"
        /* retry mode (header dword +4 = 1): #GP(0) from flat 32-bit ring-3 code (CS 0167) is retried by returning to
         * the faulting instruction, at most twice in a row for the same EIP (+8 last EIP, +12 run length); the
         * entry's vector field gets bit 8 set when retried. Genuine faults reach Windows on the third try. */
        "  cmpl $0, %ss:4(%ebx)\n  je 9f\n"
        "  cmpl $0x0D, %ss:32(%edi)\n  jne 9f\n"
        "  cmpl $0, 32(%esp)\n  jne 9f\n"
        "  cmpw $0x167, 40(%esp)\n  jne 9f\n"
        "  movl 36(%esp), %eax\n"
        "  cmpl %ss:8(%ebx), %eax\n  jne 3f\n"
        "  incl %ss:12(%ebx)\n  cmpl $2, %ss:12(%ebx)\n  ja 9f\n  jmp 4f\n"
        "3: movl %eax, %ss:8(%ebx)\n  movl $1, %ss:12(%ebx)\n"
        "4: orl $0x100, %ss:32(%edi)\n  incl %ss:16(%ebx)\n"   /* +16: total retries */
        "  popal\n  addl $4, %esp\n  iretl\n"
        "9: popal\n"
        "  jmp *%ss:0x22222222\n"
        "_stub_end:\n");

static void patch32(unsigned char *p, size_t n, DWORD from, DWORD to)
{
    size_t i;
    for (i = 0; i + 4 <= n; i++) if (*(DWORD *)(p + i) == from) { *(DWORD *)(p + i) = to; return; }
    printf("patch %08lx not found\n", from);
}

int main(int argc, char **argv)
{
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, VIEW_SIZE, "GPLOG_RING_V1");
    BOOL existed = GetLastError() == ERROR_ALREADY_EXISTS;
    unsigned char *v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    struct { WORD limit; DWORD base; } __attribute__((packed)) idtr;
    FILE *f; int vec;
    if (!v) { printf("no view\n"); return 1; }
    if (argc > 1 && !strcmp(argv[1], "dump")) {
        DWORD n = *(DWORD *)(v + LOG_OFF), i, first = n > ENTRIES ? n - ENTRIES : 0;
        printf("%s: %lu entries logged, retry mode %lu, %lu retries\n", (char *)v, n, *(DWORD *)(v + LOG_OFF + 4), *(DWORD *)(v + LOG_OFF + 16));
        for (i = first; i < n; i++) {
            DWORD *e = (DWORD *)(v + LOG_OFF + 64 + (i % ENTRIES) * ENTRY_SZ);
            WORD *s = (WORD *)(e + 6);
            printf("%5lu vec %02lx err %08lx %04lx:%08lx efl %08lx %04lx:%08lx ds %04x es %04x fs %04x gs %04x ebp %08lx tsc %08lx\n",
                   i, e[8], e[0], e[2] & 0xffff, e[1], e[3], e[5] & 0xffff, e[4], s[0], s[1], s[2], s[3], e[10], e[11]);
        }
        n = *(DWORD *)(v + LOG_OFF + 20);
        printf("flat ring-3 (first %d kept): %lu\n", FLAT_MAX, n);
        for (i = 0; i < n && i < FLAT_MAX; i++) {
            DWORD *e = (DWORD *)(v + FLAT_OFF + i * ENTRY_SZ);
            printf("F%3lu vec %02lx err %08lx %04lx:%08lx %04lx:%08lx tsc %08lx\n",
                   i, e[8], e[0], e[2] & 0xffff, e[1], e[5] & 0xffff, e[4], e[11]);
        }
        return 0;
    }
    if (existed) { printf("GPLOG already resident\n"); return 1; }
    if ((DWORD)(ULONG_PTR)v < 0x80000000u) { printf("view %p not in the shared arena\n", v); return 1; }
    memset(v, 0, VIEW_SIZE);
    strcpy((char *)v, "GPLOG-RING-v1");
    if (argc > 1 && !strcmp(argv[1], "retry")) *(DWORD *)(v + LOG_OFF + 4) = 1;
    __asm__ volatile("sidt %0" : "=m"(idtr));
    for (vec = 0x0C; vec <= 0x0D; vec++) {
        unsigned char *gate = (unsigned char *)(ULONG_PTR)(idtr.base + vec * 8);
        unsigned char *stub = v + 0x100 + (vec - 0x0C) * 0x200;
        DWORD *orig = (DWORD *)(v + 0x40 + (vec - 0x0C) * 4);
        size_t n = stub_end - stub_start;
        *orig = gate[0] | (gate[1] << 8) | (gate[6] << 16) | ((DWORD)gate[7] << 24);
        memcpy(stub, stub_start, n);
        patch32(stub, n, 0x11111111, (DWORD)(ULONG_PTR)(v + LOG_OFF));
        patch32(stub, n, 0x22222222, (DWORD)(ULONG_PTR)orig);
        patch32(stub, n, 0x33333333, (DWORD)vec);
        if (gate[2] != 0x28 || gate[3] != 0) { printf("gate %x selector %02x%02x not 28h - not touching it\n", vec, gate[3], gate[2]); continue; }
        {   /* switch the gate atomically (lock cmpxchg8b): a #GP can arrive at any time; ring-3 cli would itself fault */
            DWORD sa = (DWORD)(ULONG_PTR)stub;
            DWORD olo = *(DWORD *)gate, ohi = *(DWORD *)(gate + 4);
            DWORD nlo = (olo & 0xFFFF0000u) | (sa & 0xFFFF), nhi = (ohi & 0x0000FFFFu) | (sa & 0xFFFF0000u);
            __asm__ volatile("lock cmpxchg8b %0" : "+m"(*(unsigned long long *)gate), "+a"(olo), "+d"(ohi) : "b"(nlo), "c"(nhi) : "memory", "cc");
        }
    }
    f = fopen("C:\\GPLOG.TXT", "w");
    if (f) { fprintf(f, "GPLOG view %p log %p orig0C %08lx orig0D %08lx\n", v, v + LOG_OFF, *(DWORD *)(v + 0x40), *(DWORD *)(v + 0x44)); fclose(f); }
    printf("installed: view %p\n", v);
    for (;;) Sleep(60000);
}
