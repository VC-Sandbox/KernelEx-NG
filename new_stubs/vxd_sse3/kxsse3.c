/*
 * KXSSE3.VXD - KernelEx-NG (dynamically loaded): SSE3 instructions for processors that have SSE2 but not SSE3 (Pentium M, Pentium 4
 * Willamette / Northwood, early Athlon 64). Chromium and other programs built since about 2021 contain them as ordinary compiled code.
 *
 * Such a processor raises an invalid-opcode fault (#UD, vector 6). For the REGISTERED processes the driver looks at the instruction there,
 * does its work with SSE2 (sse3/sse3core.h) and returns behind it. That costs a fraction of Windows 98's own exception dispatch into the
 * program (see ARCHITECTURE.md). It is only the quick way: whatever it does not finish at once goes on to the previous handler unchanged and
 * reaches kexnt.dll (sse3_ext.c) as an ordinary exception, where the same instructions are computed in ring 3:
 *   - a page of the instruction or of the operand is not present, not the program's or not writable (interrupts are off here: no paging)
 *   - the thread's FPU / SSE registers are not loaded (CR0.TS: Windows loads them at the first use in ring 3)
 *   - FS / GS overrides, segments other than the flat ones, a misaligned operand, an unmasked SSE exception, a pending x87 exception
 *   - every instruction that is not SSE3: a real illegal instruction reaches the program as before
 * Nothing is hooked before the first process registers, and nothing at all on a processor with SSE3 or without SSE2. CPUID is not touched.
 *
 *   IOCTL 1  VERSION   out: {version}
 *   IOCTL 2  REGISTER  the calling process, until its device handle is closed (Windows does that at its end). 50 = not this processor or this Windows
 *   IOCTL 3  STATS     out: {done, passed on: not registered, FPU not loaded, not SSE3, segment, alignment, page, exception; then done per
 *                      instruction (S3_ order, 12 DWORDs)}
 *   IOCTL 4  DIAG      out: {CR0, CR4, CR3, IDT base, vectors 0, 1, 6, 7 (2 DWORDs each), page tables readable, registered processes, own handler}
 *
 * Page tables: read through Windows 98's own window at FF800000h (4 bytes per page; the page directory at FFBFE000h). Checked against CR3 before
 * the vector is hooked; if it is not there, nothing is hooked.
 * Built with Open Watcom like KEXALIAS.VXD. -DS3_MEASURE (never shipped): vector 0 too, "div ecx" with ecx = 0 in front of an SSE3
 * instruction, to time the same path on a processor or hypervisor where #UD cannot be timed.
 */
#include "winhack.h"
#include "vmm.h"

#define KXSSE3_VERSION 1
#define NREG 128
#define VWIN32__GetCurrentProcessHandle 0x0D

void KXSSE3_control(void);

DDB VXD_DDB = {
	0, DDK_VERSION, 0, 1, 0, 0, "KXSSE3  ", Undefined_Init_Order, (DWORD)KXSSE3_control,
	0, 0, 0, 0, 0, 0, 0, 0, 'Prev', sizeof(DDB), 'Rsv1', 'Rsv2', 'Rsv3',
};

void s3_call(const void *code, void *a, const void *b);
#pragma aux s3_call = "call ecx" parm [ecx] [eax] [edx] modify exact [8087];
#define S3_CALL1(c, a) s3_call((c), (a), 0)
#define S3_CALL2(c, a, b) s3_call((c), (a), (b))
#include "../sse3/sse3core.h"

typedef struct { DWORD es, ds, edi, esi, ebp, esp0, ebx, edx, ecx, eax, eip, cs, efl, esp, ss; } FR;

static DWORD g_proc[NREG], g_hdev[NREG], g_tag[NREG], g_n, g_last;      /* g_proc[0..g_n) packed */
static DWORD g_ucs, g_uds;                                                /* the flat ring-3 selectors */
static DWORD g_old6, g_old1, g_on;
static DWORD g_stat[8 + 12];
static BYTE g_shuf[3][64][8];                                             /* pshufd xmm_d, xmm_s, imm / ret */
#ifdef S3_MEASURE
static DWORD g_old0;
#endif

DWORD __declspec(naked) cur_proc(void)
{
	_asm {
		push ebx
		push ecx
		push edx
		push esi
		push edi
	}
	VxDCall(VWIN32, GetCurrentProcessHandle)
	_asm {
		pop edi
		pop esi
		pop edx
		pop ecx
		pop ebx
		ret
	}
}
DWORD get_cr0(void);
#pragma aux get_cr0 = "mov eax, cr0" value [eax] modify exact [eax];
DWORD get_cr3(void);
#pragma aux get_cr3 = "mov eax, cr3" value [eax] modify exact [eax];
DWORD get_cr4(void);
#pragma aux get_cr4 = 0x0F 0x20 0xE0 value [eax] modify exact [eax];
void set_dr6_bs(void);
#pragma aux set_dr6_bs = "mov eax, dr6" "or eax, 4000h" "mov dr6, eax" modify exact [eax];
DWORD irq_off(void);
#pragma aux irq_off = "pushfd" "pop eax" "cli" value [eax] modify exact [eax];
void irq_back(DWORD f);
#pragma aux irq_back = "push eax" "popfd" parm [eax] modify exact [];
void get_idt(BYTE *p);
#pragma aux get_idt = "sidt [eax]" parm [eax] modify exact [];
DWORD fnstsw(void);
#pragma aux fnstsw = "xor eax, eax" 0xDF 0xE0 value [eax] modify exact [eax];
DWORD cpuid1(DWORD *ecx_);
#pragma aux cpuid1 = "push ebx" "mov eax, 1" 0x0F 0xA2 "pop ebx" "mov [esi], ecx" parm [esi] value [edx] modify exact [eax ecx edx];

/* may ring 3 read (write) these bytes, and are the pages there? */
static int page_ok(DWORD va, DWORD n, DWORD need)
{
	DWORD p = va >> 12, last = (va + n - 1) >> 12, e;
	if (va + n < va) return 0;
	for (; p <= last; p++) {
		e = ((DWORD *)0xFFBFE000UL)[p >> 10];
		if ((e & need) != need) return 0;
		if (e & 0x80) continue;                              /* 4 MB page */
		e = ((DWORD *)0xFF800000UL)[p];
		if ((e & need) != need) return 0;
	}
	return 1;
}

#define PASS(k) do { g_stat[k]++; return 0; } while (0)
/* 0 = to the previous handler, 1 = done, 2 = done, and the program is being single-stepped */
DWORD __stdcall ud_judge(FR *f)
{
	DWORD p, i, gpr[8], sel, buf[4], src[4]; S3INS o; int avail = 15;
	if ((f->efl & 0x20000UL) || (f->cs & 0xFFFF) != g_ucs) PASS(1);
	p = cur_proc();
	if (p != g_last) {
		for (i = 0; i < g_n && g_proc[i] != p; i++) ;
		if (i == g_n) PASS(1);
		g_last = p;
	}
	if (get_cr0() & 0x0C) PASS(2);                               /* TS, EM */
	if (!page_ok(f->eip, 1, 5)) PASS(6);
	if ((f->eip & 0xFFF) > 0xFF1 && !page_ok(f->eip, 15, 5)) avail = 0x1000 - (f->eip & 0xFFF);
	gpr[0] = f->eax; gpr[1] = f->ecx; gpr[2] = f->edx; gpr[3] = f->ebx; gpr[4] = f->esp; gpr[5] = f->ebp; gpr[6] = f->esi; gpr[7] = f->edi;
	i = s3_decode((BYTE *)f->eip, avail, gpr, &o);
	if (i != 1) PASS(i ? 6 : 3);
	if (o.mem) {
		if (o.seg == 0x64 || o.seg == 0x65 || (o.seg == 0x2E && o.op == S3_FISTTP)) PASS(4);      /* (code segments cannot be written) */
		sel = o.seg == 0x2E ? g_uds : o.seg == 0x26 ? f->es : (o.seg == 0x36 || (!o.seg && o.ss)) ? f->ss : f->ds;
		if ((sel & 0xFFFF) != g_uds) PASS(4);
		if (o.aligned && (o.ea & 15)) PASS(5);
		if (o.ea < 0x10000UL) PASS(6);
		if (!page_ok(o.ea, o.size, o.op == S3_FISTTP ? 7 : 5)) PASS(6);
	}
	if (o.op == S3_FISTTP) {
		if (fnstsw() & 0x80) PASS(7);                        /* an exception is pending: the program has to see it first */
		if (s3_fisttp(o.size, buf)) {
			if (o.size == 2) *(WORD *)o.ea = (WORD)buf[0];
			else { ((DWORD *)o.ea)[0] = buf[0]; if (o.size == 8) ((DWORD *)o.ea)[1] = buf[1]; }
		}
	} else if (!o.mem && o.op <= S3_MOVDDUP) {
		S3_CALL1(g_shuf[o.op - 1][o.reg * 8 + o.rm], 0);
	} else if (o.op == S3_LDDQU) {
		S3_CALL1(&s3_ld[o.reg], (void *)o.ea);
	} else {
		if (o.mem) { for (i = 0; i < (DWORD)(o.size >> 2); i++) src[i] = ((DWORD *)o.ea)[i]; }
		else S3_CALL1(&s3_st[o.rm], src);
		if (o.op > S3_LDDQU) S3_CALL1(&s3_st[o.reg], buf);
		if (!s3_xmm(o.op, buf, src)) PASS(7);
		S3_CALL1(&s3_ld[o.reg], buf);
	}
	g_stat[0]++; g_stat[8 + o.op]++;
	f->eip += o.len;
	f->efl &= ~0x10000UL;                                          /* RF belongs to the instruction that is done */
	if (f->efl & 0x100) { set_dr6_bs(); return 2; }
	return 1;
}

void __declspec(naked) ud_entry(void)
{
	_asm {
		pushad
		push ds
		push es
		mov ax, ss
		mov ds, ax
		mov es, ax
		cld
		push esp
		call ud_judge
		cmp eax, 1
		pop es
		pop ds
		je done
		ja step
		popad
		jmp dword ptr cs:[g_old6]
	done:
		popad
		iretd
	step:
		popad
		jmp dword ptr cs:[g_old1]
	}
}
#ifdef S3_MEASURE
DWORD __stdcall de_judge(FR *f)
{
	DWORD r;
	if ((f->efl & 0x20000UL) || (f->cs & 0xFFFF) != g_ucs || !page_ok(f->eip, 8, 5) || *(WORD *)f->eip != 0xF1F7) return 0;
	f->eip += 2; r = ud_judge(f); if (!r) f->eip -= 2;
	return r;
}
void __declspec(naked) de_entry(void)
{
	_asm {
		pushad
		push ds
		push es
		mov ax, ss
		mov ds, ax
		mov es, ax
		cld
		push esp
		call de_judge
		test eax, eax
		pop es
		pop ds
		jnz done
		popad
		jmp dword ptr cs:[g_old0]
	done:
		popad
		iretd
	}
}
#endif

static DWORD *idt(void) { BYTE b[8]; get_idt(b); return *(DWORD **)(b + 2); }
static DWORD gate_off(DWORD *g) { return (g[0] & 0xFFFF) | (g[1] & 0xFFFF0000UL); }
static int self_map(void)                                                    /* is FFBFE000h the page directory in use? */
{
	DWORD e;
	e = ((DWORD *)0xFFBFE000UL)[0x3FE];                                  /* the entry that maps the window itself */
	return ((e ^ get_cr3()) & 0xFFFFF000UL) == 0 && (e & 1);
}
static int cpu_ok(void)
{
	DWORD d, c;
	d = cpuid1(&c);
#ifdef S3_MEASURE
	c &= ~1UL;
#endif
	return (d & 0x07000000UL) == 0x07000000UL && !(c & 1) && (get_cr4() & 0x200);    /* FXSR, SSE, SSE2; no SSE3; Windows keeps the SSE registers */
}
static void set_gate(DWORD *g, DWORD fn)
{
	DWORD a = (g[0] & 0xFFFF0000UL) | (fn & 0xFFFF), b = (fn & 0xFFFF0000UL) | (g[1] & 0x6000) | 0x8E00;   /* interrupt gate, DPL kept */
	g[0] = a; g[1] = b;
}
static int hook(void)
{
	DWORD *t = idt(), i, j, f; static const BYTE imm[3] = { 0xA0, 0xF5, 0x44 }; BYTE *q;
	if (g_on) return 1;
	if (!cpu_ok() || !self_map() || !page_ok((DWORD)t, 64, 3)) return 0;
	for (i = 0; i < 8; i++) if ((i == 0 || i == 1 || i == 6) && ((t[i * 2] >> 16) != 0x28 || (t[i * 2 + 1] & 0x8E00) != 0x8E00)) return 0;   /* a 32-bit gate into VMM's flat code */
	for (i = 0; i < 3; i++)
		for (j = 0; j < 64; j++) { q = g_shuf[i][j]; q[0] = 0x66; q[1] = 0x0F; q[2] = 0x70; q[3] = (BYTE)(0xC0 | j); q[4] = imm[i]; q[5] = 0xC3; }
	f = irq_off();
	g_old6 = gate_off(t + 12); g_old1 = gate_off(t + 2);
	set_gate(t + 12, (DWORD)ud_entry);
#ifdef S3_MEASURE
	g_old0 = gate_off(t); set_gate(t, (DWORD)de_entry);
#endif
	g_on = 1;
	irq_back(f);
	return 1;
}

/* a flat 32-bit ring-3 selector (code: 1, data: 0)? The caller names its own; a wrong one is refused. */
DWORD sel_lar(DWORD s);
#pragma aux sel_lar = "lar eax, eax" "jz ok" "xor eax, eax" "ok:" parm [eax] value [eax] modify exact [eax];
DWORD sel_lsl(DWORD s);
#pragma aux sel_lsl = "lsl eax, eax" "jz ok" "xor eax, eax" "ok:" parm [eax] value [eax] modify exact [eax];
static int flat_sel(DWORD s, DWORD code)          /* base 0 is not checked: KERNEL32 has one flat pair for all programs */
{
	DWORD a = sel_lar(s), l = sel_lsl(s);
	if ((s & 3) != 3 || s >= 0x10000UL) return 0;
	if (code) return (a & 0x40F800UL) == 0x40F800UL && l == 0xFFFFFFFFUL;
	if ((a & 0x40FC00UL) == 0x40F400UL) return l < 0x10000UL;   /* Windows 98: expand-down, everything above about CE60h (ud_judge passes on what is below 64 KB) */
	return (a & 0x40FC00UL) == 0x40F000UL && l == 0xFFFFFFFFUL;
}
DWORD __stdcall KXSSE3_ioctl(DWORD vm, struct DIOCParams *p)
{
	DWORD *out = (DWORD *)p->lpOutBuffer, *in = (DWORD *)p->lpInBuffer, i, j, f, n = 0, r = 0, *t;
	switch (p->dwIoControlCode) {
	case DIOC_OPEN:
		return 0;
	case DIOC_CLOSEHANDLE:
		f = irq_off();
		for (i = j = 0; i < g_n; i++)
			if (g_hdev[i] != p->hDevice || g_tag[i] != p->tagProcess) { g_proc[j] = g_proc[i]; g_hdev[j] = g_hdev[i]; g_tag[j] = g_tag[i]; j++; }
		g_n = j; g_last = 0;
		irq_back(f);
		return 0;
	case 1:
		if (!out || p->cbOutBuffer < 4) return 87;
		out[0] = KXSSE3_VERSION; n = 4; break;
	case 2:                                                          /* in: the caller's CS and DS */
		if (!in || p->cbInBuffer < 8 || !in[0] || !in[1]) return 87;
		if (g_on && (g_ucs != in[0] || g_uds != in[1])) return 50;
		if (!flat_sel(in[0], 1) || !flat_sel(in[1], 0)) return 87;
		i = cur_proc(); if (!i) return 50;
		g_ucs = in[0]; g_uds = in[1];
		if (!hook()) return 50;
		f = irq_off();
		for (j = 0; j < g_n && g_proc[j] != i; j++) ;
		if (j == g_n) { if (g_n < NREG) { g_proc[g_n] = i; g_hdev[g_n] = p->hDevice; g_tag[g_n] = p->tagProcess; g_n++; } else r = 8; }
		irq_back(f);
		return r;
	case 3:
		if (!out || p->cbOutBuffer < sizeof(g_stat)) return 87;
		for (i = 0; i < sizeof(g_stat) / 4; i++) out[i] = g_stat[i];
		n = sizeof(g_stat); break;
	case 4:
		if (!out || p->cbOutBuffer < 60) return 87;
		t = idt(); out[0] = get_cr0(); out[1] = get_cr4(); out[2] = get_cr3(); out[3] = (DWORD)t;
		for (i = 0; i < 4; i++) { j = i == 0 ? 0 : i == 1 ? 1 : i + 4; out[4 + i * 2] = t[j * 2]; out[5 + i * 2] = t[j * 2 + 1]; }
		out[12] = self_map(); out[13] = g_n; out[14] = (DWORD)ud_entry; n = 60; break;
	default:
		return 50;
	}
	if (p->lpcbBytesReturned) *(DWORD *)p->lpcbBytesReturned = n;
	return 0;
}

void __declspec(naked) KXSSE3_control(void)
{
	_asm {
		cmp eax, W32_DEVICEIOCONTROL
		jnz not_ioctl
		push esi
		push ebx
		call KXSSE3_ioctl
		clc
		ret
	not_ioctl:
		cmp eax, 1Ch                       ; SYS_DYNAMIC_DEVICE_EXIT: stays once hooked
		jnz ok
		cmp dword ptr g_on, 0
		jz ok
		stc
		ret
	ok:
		clc
		ret
	}
}
