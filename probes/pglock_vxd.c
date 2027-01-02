/* PGLOCK.VXD - a test driver for probes/pglock.c, never on the CD; for VMM.VXD of Windows 98 SE only (fixed address of the frame table). Build like vxd_alias/: IOCTL 1 out {lin page, pte, tries}: driver heap blocks until one holds a page with the wanted kind of entry (in[0]: 1 = bit 800h, 0 = without);
 * IOCTL 2 in {lin page, rounds<=8} out 16 bytes per step: the 13 bytes of the frame entry, before and after each lock+unlock as NTKERN does it */
#include "winhack.h"
#include "vmm.h"
void PGLOCK_control(void);
DDB VXD_DDB = { 0, DDK_VERSION, 0, 1, 0, 0, "PGLOCK  ", Undefined_Init_Order, (DWORD)PGLOCK_control, 0, 0, 0, 0, 0, 0, 0, 0, 'Prev', sizeof(DDB), 'Rsv1', 'Rsv2', 'Rsv3' };
ULONG __declspec(naked) __cdecl k_CopyPageTable(ULONG a, ULONG n, DWORD *b, ULONG f) 
{
	VMMJmp(_CopyPageTable);
}
ULONG __declspec(naked) __cdecl k_LinPageLock(ULONG p, ULONG n, ULONG f) 
{
	VMMJmp(_LinPageLock);
}
ULONG __declspec(naked) __cdecl k_LinPageUnLock(ULONG p, ULONG n, ULONG f) 
{
	VMMJmp(_LinPageUnLock);
}
PVOID __declspec(naked) __cdecl k_HeapAllocate(ULONG n, ULONG f) 
{
	VMMJmp(_HeapAllocate);
}
static void show(DWORD frame, DWORD *o) { BYTE *t = *(BYTE **)0xC0015FF4UL + frame * 13, *d = (BYTE *)o; int i; for (i = 0; i < 16; i++) d[i] = i < 13 ? t[i] : 0; }
DWORD __stdcall PGLOCK_ioctl(DWORD vm, struct DIOCParams *p)
{
	DWORD *in = (DWORD *)p->lpInBuffer, *out = (DWORD *)p->lpOutBuffer, i, pte, l, want, pg, r;
	switch (p->dwIoControlCode) {
	case 0: case 0xFFFFFFFFUL: return 0;
	case 1:
		want = in[0]; out[0] = 0;
		for (i = 0; i < 3000; i++) {
			l = (DWORD)k_HeapAllocate(8192, 0); if (!l) break;
			pte = 0; k_CopyPageTable((l + 4095) >> 12, 1, &pte, 0);
			if ((pte & 1) && ((pte & 0x800) != 0) == want) { out[0] = (l + 4095) >> 12; out[1] = pte; out[2] = i; break; }
		}
		break;
	case 2:
		pg = in[0]; r = in[1]; pte = 0; k_CopyPageTable(pg, 1, &pte, 0); show(pte >> 12, out);
		for (i = 1; i <= r && i <= 8; i++) { k_LinPageLock(pg, 1, 0x04000000UL); k_LinPageUnLock(pte >> 12, 1, 0x04000000UL); show(pte >> 12, out + 4 * i); }
		break;
	default: return 50;
	}
	if (p->lpcbBytesReturned) *(DWORD *)p->lpcbBytesReturned = p->cbOutBuffer;
	return 0;
}
void __declspec(naked) PGLOCK_control(void)
{
	_asm {
		cmp eax, W32_DEVICEIOCONTROL
		jnz fine
		push esi
		push ebx
		call PGLOCK_ioctl
	fine:
		clc
		ret
	}
}
