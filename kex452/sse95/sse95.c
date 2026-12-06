/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  SSE95.VXD - SSE for programs on Windows 95 (optional, chosen at install).
 *
 *  Windows 95 predates SSE: it never sets CR4.OSFXSR, so every SSE instruction faults (invalid opcode), and its
 *  VMM saves a thread's floating-point state with FNSAVE, which does not include the XMM registers. Windows 98 SE
 *  sets CR4.OSFXSR (and not OSXMMEXCPT: an unmasked SSE exception is an invalid opcode there - measured,
 *  verify/ksse.c). This VxD does the same on Windows 95 and gives every thread its own XMM0-7 and MXCSR:
 *
 *   - Sys_Critical_Init: only on Windows 95 (VMM 4.00), only on a CPU with CPUID, FXSR and SSE, and only while
 *     CR4.OSFXSR is still clear; otherwise the VxD stays inactive. From then on every new thread gets a save area.
 *     Device_Init sets CR4.OSFXSR and installs a thread-switch callback (Call_When_Thread_Switched, VMM 4.0).
 *   - On every thread switch the callback stores the old thread's XMM0-7 and MXCSR in that thread's save area and
 *     loads the new thread's. Plain MOVUPS/STMXCSR/LDMXCSR: the x87 registers, which the VMM switches lazily with
 *     CR0.TS and FNSAVE/FRSTOR, are not touched, and CR0.TS is put back as it was - the VMM's own floating-point
 *     handling is unchanged.
 *   - Save areas: one per thread, allocated at Create_Thread and freed at Destroy_Thread (a VM's initial thread,
 *     which gets neither: at VM_Init and Destroy_VM), found through a table keyed by thread handle (no VMM
 *     internals). A new thread starts with zero XMM registers and MXCSR 1F80h, as
 *     on Windows 98 SE. A thread without an area (one that existed before the VxD started) gets that same clean
 *     state and keeps nothing.
 *   - If something cleared CR4.OSFXSR (a BIOS on resume), the callback sets it again.
 *
 *  DeviceIoControl 1 (\\.\SSE95): {version, active, switches, threads with an area, switches to threads without,
 *  CR4 fixes, table full}; 2: the first 16 threads switched to without an area {count, (handle, switches)...} -
 *  for the tests.
 *  Only documented VMM services. Built with Open Watcom like VKrnlEx.vxd (vmm.h: MIT, JHRobotics' vmdisp9x).
 */
#include "winhack.h"
#include "vmm.h"

#define SSE95_VERSION 1

#define VMM__Get_VMM_Version 0
#define VMM___HeapAllocate 79
#define VMM___HeapFree 81
#define VMM__Call_When_Thread_Switched 260
#define VMM__Get_Cur_Thread_Handle 264

void SSE95_control(void);

/* must be the first data of the image (VxD loader / wlink) */
DDB VXD_DDB = {
	0,                              /* next */
	DDK_VERSION,
	0,                              /* Undefined_Device_ID: no services exported */
	1, 0,                           /* version */
	0,                              /* flags */
	"SSE95   ",
	Undefined_Init_Order,
	(DWORD)SSE95_control,
	0, 0,                           /* V86 / PM API */
	0, 0, 0,                        /* V86/PM API CS:IP, reference data */
	0, 0,                           /* service table, count */
	0,                              /* Win32 service table */
	'Prev',
	sizeof(DDB),
	'Rsv1', 'Rsv2', 'Rsv3',
};

/* a thread's SSE state: XMM0-7, MXCSR (16-byte multiple) */
typedef struct
{
	BYTE xmm[128];
	DWORD mxcsr;
	DWORD pad[3];
} sse_area;

/* thread handle -> save area; linear probing, deletion by moving entries back */
#define TABLE_BITS 12                   /* 4096 threads: more than Windows 95 can run at once */
#define TABLE_SIZE (1 << TABLE_BITS)
typedef struct { DWORD thread; sse_area* area; } slot;
static slot table[TABLE_SIZE];

static DWORD ready;                     /* Sys_Critical_Init found Windows 95 and an SSE CPU: threads are tracked */
static DWORD active;                    /* Device_Init enabled SSE */
static DWORD stat_switches, stat_areas, stat_noarea, stat_cr4fix, stat_full;
/* diagnostics: the first threads switched to without an area (IOCTL 2) */
#define NOAREA_MAX 16
static DWORD noarea_thread[NOAREA_MAX], noarea_count[NOAREA_MAX], noarea_n;

static void __cdecl note_noarea(DWORD t)
{
	DWORD i;
	for (i = 0 ; i < noarea_n ; i++)
		if (noarea_thread[i] == t)
		{
			noarea_count[i]++;
			return;
		}
	if (noarea_n < NOAREA_MAX)
	{
		noarea_thread[noarea_n] = t;
		noarea_count[noarea_n++] = 1;
	}
}

static DWORD hash(DWORD t)
{
	return ((t >> 4) * 2654435761UL) >> (32 - TABLE_BITS);
}

/* (called with interrupts disabled from the switch callback, or by the control messages under cli) */
static sse_area* __cdecl find_area(DWORD t)
{
	DWORD i = hash(t), n;
	if (!t)
		return 0;
	for (n = 0 ; n < TABLE_SIZE ; n++, i = (i + 1) & (TABLE_SIZE - 1))
	{
		if (table[i].thread == t)
			return table[i].area;
		if (!table[i].thread)
			return 0;
	}
	return 0;
}

static int insert(DWORD t, sse_area* a)
{
	DWORD i = hash(t), n;
	for (n = 0 ; n < TABLE_SIZE ; n++, i = (i + 1) & (TABLE_SIZE - 1))
		if (!table[i].thread || table[i].thread == t)
		{
			table[i].thread = t;
			table[i].area = a;
			return 1;
		}
	return 0;
}

static sse_area* remove_thread(DWORD t)
{
	DWORD i = hash(t), j, n;
	sse_area* a;
	for (n = 0 ; n < TABLE_SIZE ; n++, i = (i + 1) & (TABLE_SIZE - 1))
	{
		if (!table[i].thread)
			return 0;
		if (table[i].thread == t)
			break;
	}
	if (n == TABLE_SIZE)
		return 0;
	a = table[i].area;
	table[i].thread = 0;
	table[i].area = 0;
	/* move back the entries after it that would no longer be found */
	for (j = (i + 1) & (TABLE_SIZE - 1) ; table[j].thread ; j = (j + 1) & (TABLE_SIZE - 1))
	{
		DWORD h = hash(table[j].thread);
		/* entry j stays if its home h lies cyclically in (i, j] */
		if (i <= j ? (h > i && h <= j) : (h > i || h <= j))
			continue;
		table[i] = table[j];
		table[j].thread = 0;
		table[j].area = 0;
		i = j;
	}
	return a;
}

static DWORD irq_off(void)
{
	DWORD f;
	_asm {
		pushfd
		pop eax
		mov f, eax
		cli
	}
	return f;
}

static void irq_restore(DWORD f)
{
	_asm {
		mov eax, f
		push eax
		popfd
	}
}

static sse_area* __cdecl heap_alloc(DWORD size)
{
	sse_area* p;
	_asm {
		push 0
		push size
		VMMCall(_HeapAllocate)
		add esp, 8
		mov p, eax
	}
	return p;
}

static void __cdecl heap_free(void* p)
{
	_asm {
		push 0
		push p
		VMMCall(_HeapFree)
		add esp, 8
	}
}

static void init_area(sse_area* a)
{
	DWORD i;
	for (i = 0 ; i < 128 ; i++)
		a->xmm[i] = 0;
	a->mxcsr = 0x1F80;
}

/* Create_Thread (EDI = the new thread) */
static void __cdecl on_create(DWORD t)
{
	sse_area* a = heap_alloc(sizeof(sse_area));
	DWORD f;
	if (!a)
		return;
	init_area(a);
	f = irq_off();
	if (insert(t, a))
		stat_areas++;
	else
	{
		stat_full++;
		irq_restore(f);
		heap_free(a);
		return;
	}
	irq_restore(f);
}

/* Destroy_Thread (EDI = the thread) */
static void __cdecl on_destroy(DWORD t)
{
	DWORD f = irq_off();
	sse_area* a = remove_thread(t);
	if (a)
		stat_areas--;
	irq_restore(f);
	if (a)
		heap_free(a);
}

/* the thread switch: EAX = the old thread, EDI = the new thread (VMM 4.0 Call_When_Thread_Switched) */
static void __declspec(naked) on_switch(void)
{
	_asm {
		pushad
		pushfd
		cli
		inc stat_switches
		/* CR4.OSFXSR still set? */
		mov ecx, cr4
		test ecx, 200h
		jnz cr4_ok
		or ecx, 200h
		mov cr4, ecx
		inc stat_cr4fix
	cr4_ok:
		mov ebx, edi                    /* the new thread */
		push eax
		call find_area
		add esp, 4
		mov esi, eax                    /* old thread's area or 0 */
		push ebx
		call find_area
		add esp, 4
		mov edi, eax                    /* new thread's area or 0 */
		mov edx, cr0
		clts
#ifdef SSE95_NEGATIVE_CONTROL
		jmp loaded                      /* test build: SSE on, registers NOT switched - verify/ksse.c must fail */
#endif
		test esi, esi
		jz no_save
		movups [esi], xmm0
		movups [esi+16], xmm1
		movups [esi+32], xmm2
		movups [esi+48], xmm3
		movups [esi+64], xmm4
		movups [esi+80], xmm5
		movups [esi+96], xmm6
		movups [esi+112], xmm7
		stmxcsr [esi+128]
	no_save:
		test edi, edi
		jz fresh
		movups xmm0, [edi]
		movups xmm1, [edi+16]
		movups xmm2, [edi+32]
		movups xmm3, [edi+48]
		movups xmm4, [edi+64]
		movups xmm5, [edi+80]
		movups xmm6, [edi+96]
		movups xmm7, [edi+112]
		ldmxcsr [edi+128]
		jmp loaded
	fresh:
		/* a thread without an area: clean registers, nothing of the old thread */
		inc stat_noarea
		push ebx
		call note_noarea
		add esp, 4
		xorps xmm0, xmm0
		xorps xmm1, xmm1
		xorps xmm2, xmm2
		xorps xmm3, xmm3
		xorps xmm4, xmm4
		xorps xmm5, xmm5
		xorps xmm6, xmm6
		xorps xmm7, xmm7
		push 1F80h
		ldmxcsr [esp]
		add esp, 4
	loaded:
		test edx, 8                     /* CR0.TS as it was */
		jz ts_clear
		mov cr0, edx
	ts_clear:
		popfd
		popad
		ret
	}
}

static DWORD cpu_ok(void)
{
	DWORD ok = 0;
	_asm {
		/* CPUID exists when the EFLAGS ID bit can be changed */
		pushfd
		pop eax
		mov ecx, eax
		xor eax, 200000h
		push eax
		popfd
		pushfd
		pop eax
		push ecx
		popfd
		xor eax, ecx
		test eax, 200000h
		jz done
		xor eax, eax
		cpuid
		cmp eax, 1
		jb done
		mov eax, 1
		cpuid
		and edx, 03000000h              /* FXSR (24) and SSE (25) */
		cmp edx, 03000000h
		jne done
		mov ok, 1
	done:
	}
	return ok;
}

static DWORD vmm_version(void)
{
	DWORD v;
	_asm {
		VMMCall(Get_VMM_Version)
		movzx eax, ax
		mov v, eax
	}
	return v;
}

static DWORD cur_thread(void)
{
	DWORD t;
	_asm {
		VMMCall(Get_Cur_Thread_Handle)
		mov t, edi
	}
	return t;
}

/* a VM's initial thread gets no Create_Thread: VM_Init (in that thread) gives it an area, Destroy_VM frees it */
#define VMS_MAX 64
static DWORD vm_handle[VMS_MAX], vm_thread[VMS_MAX];

static void __cdecl on_vm_init(DWORD vm)
{
	DWORD t = cur_thread(), i, f;
	if (!find_area(t))
		on_create(t);
	f = irq_off();
	for (i = 0 ; i < VMS_MAX ; i++)
		if (!vm_handle[i])
		{
			vm_handle[i] = vm;
			vm_thread[i] = t;
			break;
		}
	irq_restore(f);
}

static void __cdecl on_vm_destroy(DWORD vm)
{
	DWORD i, t = 0, f = irq_off();
	for (i = 0 ; i < VMS_MAX ; i++)
		if (vm_handle[i] == vm)
		{
			t = vm_thread[i];
			vm_handle[i] = vm_thread[i] = 0;
			break;
		}
	irq_restore(f);
	if (t)
		on_destroy(t);
}

/* Sys_Critical_Init: decide early, so every thread created from now on gets an area */
static void __cdecl critical_init(void)
{
	DWORD cr4v;
	if (vmm_version() != 0x0400 || !cpu_ok())
		return;
	_asm {
		mov eax, cr4
		mov cr4v, eax
	}
	if (cr4v & 0x200)
		return;                         /* the system already handles SSE */
	ready = 1;
	/* the thread running now gets an area too */
	on_create(cur_thread());
}

static void __cdecl device_init(void)
{
	if (!ready)
		return;
	if (!find_area(cur_thread()))
		on_create(cur_thread());
	_asm {
		mov eax, cr4
		or eax, 200h
		mov cr4, eax
		/* clean SSE state to start from */
		mov edx, cr0
		clts
		xorps xmm0, xmm0
		xorps xmm1, xmm1
		xorps xmm2, xmm2
		xorps xmm3, xmm3
		xorps xmm4, xmm4
		xorps xmm5, xmm5
		xorps xmm6, xmm6
		xorps xmm7, xmm7
		push 1F80h
		ldmxcsr [esp]
		add esp, 4
		mov cr0, edx
		mov esi, offset on_switch
		VMMCall(Call_When_Thread_Switched)
	}
	active = 1;
}

DWORD __stdcall SSE95_ioctl(DWORD vm, struct DIOCParams* p)
{
	DWORD* out = (DWORD*) p->lpOutBuffer;
	switch (p->dwIoControlCode)
	{
	case DIOC_OPEN:
		return 0;
	case 1:
		if (!out || p->cbOutBuffer < 28)
			return 87;
		out[0] = SSE95_VERSION;
		out[1] = active;
		out[2] = stat_switches;
		out[3] = stat_areas;
		out[4] = stat_noarea;
		out[5] = stat_cr4fix;
		out[6] = stat_full;
		if (p->lpcbBytesReturned)
			*(DWORD*) p->lpcbBytesReturned = 28;
		return 0;
	case 2:
	{
		/* {count, then per thread: handle, switches to it} */
		DWORD i;
		if (!out || p->cbOutBuffer < 4 + NOAREA_MAX * 8)
			return 87;
		out[0] = noarea_n;
		for (i = 0 ; i < noarea_n ; i++)
		{
			out[1 + i * 2] = noarea_thread[i];
			out[2 + i * 2] = noarea_count[i];
		}
		if (p->lpcbBytesReturned)
			*(DWORD*) p->lpcbBytesReturned = 4 + noarea_n * 8;
		return 0;
	}
	}
	return 50;                          /* ERROR_NOT_SUPPORTED */
}

void __declspec(naked) SSE95_control(void)
{
	_asm {
		cmp eax, Sys_Critical_Init
		jnz not_critical
		pushad
		call critical_init
		popad
		clc
		ret
	not_critical:
		cmp eax, Device_Init
		jnz not_init
		pushad
		call device_init
		popad
		clc
		ret
	not_init:
		cmp eax, Create_Thread
		jnz not_create
		cmp ready, 0
		je done
		pushad
		push edi
		call on_create
		add esp, 4
		popad
		clc
		ret
	not_create:
		cmp eax, Destroy_Thread
		jnz not_destroy
		cmp ready, 0
		je done
		pushad
		push edi
		call on_destroy
		add esp, 4
		popad
		clc
		ret
	not_destroy:
		cmp eax, VM_Init
		jnz not_vminit
		cmp ready, 0
		je done
		pushad
		push ebx
		call on_vm_init
		add esp, 4
		popad
		clc
		ret
	not_vminit:
		cmp eax, Destroy_VM
		jnz not_vmdestroy
		cmp ready, 0
		je done
		pushad
		push ebx
		call on_vm_destroy
		add esp, 4
		popad
		clc
		ret
	not_vmdestroy:
		cmp eax, W32_DEVICEIOCONTROL
		jnz done
		push esi
		push ebx
		call SSE95_ioctl
		clc
		ret
	done:
		clc
		ret
	}
}
