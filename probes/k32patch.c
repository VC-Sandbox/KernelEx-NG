/*
 * k32patch.c - K32PATCH.EXE: Windows 9x test probe for the Zen 2 crash hunt. Relocates the instruction sequence
 *   call BFF7A2A7 ; push edi ; push 80000002h ; push dword [esp+14h]
 * of KERNEL32 ResetEvent (BFF92C03..BFF92C11) and SetEvent (BFF92B93..BFF92BA1) into a code cave in a shared
 * memory-mapped view (same instructions, other address and alignment) and replaces the call with a jmp into it.
 * Purpose: does the impossible #GP(0) at BFF92C0E / BFF92B9E follow the instruction sequence (moves into the cave)
 * or the code address/layout (disappears)? The KERNEL32 bytes are checked first; the write is done in ring 0
 * (temporary IDT gate, like msrtool.c; Windows 9x runs ring 0 with CR0.WP clear). Stays resident (keeps the view).
 *   K32PATCH [variant]  0 = same sequence relocated; 1 = handle read into EDX before the call (no [esp+disp] load
 *                       after call/ret/pushes); 2 = mov eax,[esp+14h] + push eax; 3 = helper inlined (no call/ret);
 *                       9 = only the 16->32 entry's "push dword fs:[0]" (BFF719A3) -> mov eax,fs:[0]; push eax
 *                           (on Zen 2 this HANGS the host core within seconds: watchdog MCE, host reset - 2 of 2)
 *                       10 = the same push fs:[0] only relocated into the cave (jmp there and back)
 * Test machines only.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile DWORD g_dst, g_src, g_len;
void ring0_copy(void);
__asm__(".text\n.globl _ring0_copy\n_ring0_copy:\n"
        "  pushal\n  movl _g_src, %esi\n  movl _g_dst, %edi\n  movl _g_len, %ecx\n  cld\n  rep movsb\n  popal\n  iretl\n");

static int ring0_write(DWORD dst, const void *src, DWORD len)
{
    struct { WORD limit; DWORD base; } __attribute__((packed)) idtr;
    BYTE *gate, save[8]; DWORD h = (DWORD)(ULONG_PTR)ring0_copy;
    __asm__ volatile("sidt %0" : "=m"(idtr));
    gate = (BYTE *)(ULONG_PTR)(idtr.base + 5 * 8);
    if (IsBadWritePtr(gate, 8)) return 0;
    g_dst = dst; g_src = (DWORD)(ULONG_PTR)src; g_len = len;
    memcpy(save, gate, 8);
    gate[0] = (BYTE)h; gate[1] = (BYTE)(h >> 8); gate[2] = 0x28; gate[3] = 0; gate[4] = 0; gate[5] = 0xEE;
    gate[6] = (BYTE)(h >> 16); gate[7] = (BYTE)(h >> 24);
    __asm__ volatile("int $0x05" ::: "memory");
    memcpy(gate, save, 8);
    return 1;
}

/* site: address of "call BFF7A2A7" (e8 rel32), followed by 57 68 02 00 00 80 ff 74 24 14, resuming at site+15 */
static int g_variant;
static const BYTE expect_tail[10] = { 0x57, 0x68, 0x02, 0x00, 0x00, 0x80, 0xff, 0x74, 0x24, 0x14 };

static int patch_site(DWORD site, BYTE *cave, FILE *f)
{
    BYTE *p = (BYTE *)(ULONG_PTR)site, jmp[5]; DWORD target, i;
    if (p[0] != 0xE8 || memcmp(p + 5, expect_tail, 10)) { fprintf(f, "site %08lx: unexpected bytes, not patched\n", site); return 0; }
    target = site + 5 + *(DWORD *)(p + 1);                       /* BFF7A2A7 */
    i = 0;
#define CALL_T() do { cave[i] = 0xE8; *(DWORD *)(cave + i + 1) = target - ((DWORD)(ULONG_PTR)cave + i + 5); i += 5; } while (0)
#define B(x) (cave[i++] = (BYTE)(x))
    switch (g_variant) {
    case 1:   /* handle into EDX before the call; no [esp+disp] load after call/ret/pushes */
        B(0x8b); B(0x54); B(0x24); B(0x0c);                       /* mov edx,[esp+0Ch] */
        CALL_T(); B(0x57); B(0x68); B(0x02); B(0); B(0); B(0x80); B(0x52);   /* push edi; push 80000002h; push edx */
        break;
    case 2:   /* original order, but mov eax,[esp+14h] + push eax */
        CALL_T(); B(0x57); B(0x68); B(0x02); B(0); B(0); B(0x80);
        B(0x8b); B(0x44); B(0x24); B(0x14); B(0x50);             /* mov eax,[esp+14h]; push eax */
        break;
    case 3: { /* helper inlined: no call/ret; then the original pushes */
        BYTE *t = (BYTE *)(ULONG_PTR)target;                      /* a1 <abs32> 8b 08 ff 41 38 c3 */
        if (t[0] != 0xa1 || t[5] != 0x8b || t[6] != 0x08 || t[7] != 0xff || t[8] != 0x41 || t[9] != 0x38) { fprintf(f, "helper bytes unexpected\n"); return 0; }
        memcpy(cave + i, t, 10); i += 10;                         /* mov eax,[..]; mov ecx,[eax]; inc dword [ecx+38h] */
        memcpy(cave + i, expect_tail, 10); i += 10;
        break; }
    default:  /* 0: identical sequence, only relocated */
        CALL_T(); memcpy(cave + i, expect_tail, 10); i += 10;
    }
    cave[i] = 0xE9; *(DWORD *)(cave + i + 1) = (site + 15) - ((DWORD)(ULONG_PTR)cave + i + 5); i += 5; /* jmp back */
    jmp[0] = 0xE9; *(DWORD *)(jmp + 1) = (DWORD)(ULONG_PTR)cave - (site + 5);
    if (!ring0_write(site, jmp, 5)) { fprintf(f, "site %08lx: ring-0 write failed\n", site); return 0; }
    fprintf(f, "site %08lx patched (variant %d): jmp %p\n", site, g_variant, cave);
    return 1;
}

/* variant 9: KERNEL32 16->32 entry BFF719A3 "push dword fs:[0]" (64 ff 35 00 00 00 00, followed by 64 89 25 00 00 00 00)
 * -> jmp cave; nop; nop. Cave: mov eax,fs:[0] ; push eax ; jmp BFF719AA. (EAX is a dead temporary there.) */
static int patch_fs_push(BYTE *cave, FILE *f)
{
    static const BYTE want[14] = { 0x64, 0xff, 0x35, 0, 0, 0, 0, 0x64, 0x89, 0x25, 0, 0, 0, 0 };
    DWORD site = 0xBFF719A3, i = 0; BYTE *p = (BYTE *)(ULONG_PTR)site, jmp[7];
    if (memcmp(p, want, 14)) { fprintf(f, "site %08lx: unexpected bytes, not patched\n", site); return 0; }
    if (g_variant == 10) { memcpy(cave, want, 7); i = 7; }        /* variant 10: the original push fs:[0], only relocated */
    else {
        cave[i++] = 0x64; cave[i++] = 0xa1; cave[i++] = 0; cave[i++] = 0; cave[i++] = 0; cave[i++] = 0;   /* mov eax,fs:[0] */
        cave[i++] = 0x50;                                                                              /* push eax */
    }
    cave[i] = 0xE9; *(DWORD *)(cave + i + 1) = (site + 7) - ((DWORD)(ULONG_PTR)cave + i + 5); i += 5;   /* jmp BFF719AA */
    jmp[0] = 0xE9; *(DWORD *)(jmp + 1) = (DWORD)(ULONG_PTR)cave - (site + 5); jmp[5] = 0x90; jmp[6] = 0x90;
    if (!ring0_write(site, jmp, 7)) { fprintf(f, "site %08lx: ring-0 write failed\n", site); return 0; }
    fprintf(f, "site %08lx patched (variant %d: %s): jmp %p\n", site, g_variant, g_variant == 10 ? "push fs:[0] relocated" : "push fs:[0] -> mov eax,fs:[0]; push eax", cave);
    return 1;
}

int main(int argc, char **argv)
{
    HANDLE m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, "K32PATCH_CAVE_V1");
    BYTE *v = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    DWORD align = 0x20 - 11;                                     /* cave offset of the call */
    g_variant = argc > 1 ? atoi(argv[1]) : 0;                    /* K32PATCH [0|1|2|3] (see patch_site) */
    FILE *f = fopen("C:\\K32PATCH.TXT", "w");
    if (!f) f = stdout;
    if (!v || (DWORD)(ULONG_PTR)v < 0x80000000u) { fprintf(f, "no shared view (%p)\n", v); return 1; }
    memset(v, 0xCC, 0x1000);
    if (g_variant == 9 || g_variant == 10) patch_fs_push(v + 0x300, f);
    else {
        patch_site(0xBFF92C03, v + 0x100 + align, f);   /* ResetEvent */
        patch_site(0xBFF92B93, v + 0x200 + align, f);   /* SetEvent  */
    }
    fclose(f);
    for (;;) Sleep(60000);
}
