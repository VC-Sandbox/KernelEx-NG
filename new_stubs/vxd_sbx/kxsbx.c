/*
 * KXSBX.VXD - KernelEx-NG sandbox VxD (dynamically loaded, M5 layer 3): enforcement below kexnt.dll for the processes
 * a sandbox broker has locked down.
 *
 * kexnt's checks (token AccessCheck, layer 1) run in KERNEL32-level code inside the process; code that calls Windows
 * 98's own KERNEL32 or int 21h directly passes them by. This VxD makes the same file verdict in ring 0, for the
 * REGISTERED processes only: IFSMgr's file-system API hook sees every path operation of every Win32 or DOS caller.
 * Nothing is hooked before the first process is registered, so a Windows 98 session without a sandboxed program never
 * runs this code. From then on the hooks stay (version 3) and pass everything on while no process is registered; only the
 * int 31h vector is given back when the last registered process ends.
 *
 *   IOCTL 1  VERSION   out: {version}
 *   IOCTL 2  REGISTER  in: {flags, nread, nwrite, the caller's Win32 process id, its end routine (ring 3), strings...}: registers the CALLING process; refused (183) when it
 *                      is registered already - a registered process can never loosen its own rules.
 *                      flags: 1 reads only below the read prefixes, 2 no writes except the exact write paths,
 *                      4 enforce (else audit: verdicts logged, nothing refused), 8 children inherit the registration.
 *                      strings: uppercase UTF-16, NUL-terminated. A read prefix "C:\X\" covers the subtree, "C:\X\*"
 *                      the files directly in C:\X. A write path is exact, "C:\X\KEX*.LOG" (one star, no subfolder) or "C:\X\" (the folder and everything below). Each registration keeps its own set
 *                      (identical sets are shared, NSET distinct sets at once; none free -> 8).
 *   IOCTL 9  GRANT     in: {Win32 process id, uppercase UTF-16 path}: that process may also write there ("C:\X\": the folder and
 *                      everything below; else exactly that file). Refused (5) for a registered caller. Ends with the process.
 *   IOCTL 3  LOG       in: {first sequence number}  out: {next sequence number, count, entries (64 bytes each)}
 *   IOCTL 4  DIAG      out: {current process handle, registrations, hook installed, IDT 21h/30h/31h (2 DWORDs each),
 *                      PM vector 31h (selector, offset), then per registration {process handle, flags, how (1 registered,
 *                      2 inherited), parent}}
 *   IOCTL 5  STATUS    out: {flags of the calling process, 0 when not registered}
 *   IOCTL 6  EVENTS    in: {first sequence number}  out: {next, count, entries {seq, kind, current process, a, b}}
 *
 * Only documented services: IFSMgr_InstallFileSystemApiHook / RemoveFileSystemApiHook, VWIN32_GetCurrentProcessHandle,
 * Get_PM_Int_Vector. Built with Open Watcom like KEXALIAS.VXD.
 */
#include "winhack.h"
#include "vmm.h"

#define KXSBX_VERSION 3      /* 2: IOCTL 9, write paths that are folders (build 216); 3: one thread at a time installs hooks, they stay */
#define NREG 64
#define NLOG 2048
#define PFX_BYTES 4096

#define VWIN32__GetCurrentProcessHandle 0x0D
#define IFSMgr_DEVICE_ID 0x40
#define IFSMgr__InstallFileSystemApiHook 0x67
#define IFSMgr__RemoveFileSystemApiHook 0x68
#ifndef SYS_DYNAMIC_DEVICE_EXIT
#define SYS_DYNAMIC_DEVICE_EXIT 0x1C
#endif

#define F_READ 1
#define F_WRITE 2
#define F_ENFORCE 4
#define F_INHERIT 8
#define F_DIOC 16       /* DeviceIoControl only to KEXALIAS / KXSBX / KXSSE3 */
#define F_I31 32        /* int 31h from 32-bit code ends the process */
#define F_REGREAD 64    /* registry: no reads (opens, queries below the predefined roots) */
#define F_REGWRITE 128  /* registry: no writes */

/* IFSFN_* (ifs.h) */
#define FN_DELETE 31
#define FN_DIR 32
#define FN_FILEATTRIB 33
#define FN_OPEN 36
#define FN_RENAME 37
#define FN_SEARCH 38
#define FN_FINDOPEN 44

void KXSBX_control(void);

DDB VXD_DDB = {
	0, DDK_VERSION, 0, 1, 0, 0, "KXSBX   ", Undefined_Init_Order, (DWORD)KXSBX_control,
	0, 0, 0, 0, 0, 0, 0, 0, 'Prev', sizeof(DDB), 'Rsv1', 'Rsv2', 'Rsv3',
};

typedef int (__cdecl *IFSHOOK)(void *fsd, int fn, int drive, int restype, int cp, BYTE *pir);

typedef struct { DWORD proc, flags, how, parent, pid, kill, set; } REG;   /* set: its paths, g_set[] */
static DWORD g_obf;
static DWORD g_mask = 31;   /* hooks used: 1 file system, 2 int 31h, 4 DeviceIoControl, 8 registry, 16 V86 DOS disk (IOCTL 7, test only) */   /* VWIN32 process handle XOR Win32 process id: measured at the first registration, checked at every one */
typedef struct { DWORD seq, proc, extra; BYTE fn, verdict; WORD opt; BYTE flags, drive; WORD pad; char path[44]; } LOGE;

static REG g_reg[NREG];
static DWORD g_nreg;
static IFSHOOK * volatile g_prev;
static LOGE g_log[NLOG];
typedef struct { DWORD seq, kind, cur, a, b; } EVT;   /* kind 1 CREATE_PROCESS, 2 DESTROY_PROCESS, 3 REGISTER (a = result), 4 inherited (a = new), 5 cur_proc in an IOCTL */
#define NEVT 256
static EVT g_evt[NEVT];
static DWORD g_eseq;
static DWORD g_seq;
/* Paths per registration: each program has its own folder and log path, so one global set (defined by whichever process
 * registered first) gave a second program - or Chromium after a long-lived registration of another program - the wrong
 * folder and log path (measured: every write of Chromium's KEXCRASH log refused). Identical sets are shared. */
#define NSET 8
typedef struct { DWORD refs, nread, nwrite, words; WORD pfx[PFX_BYTES / 2]; } PSET;   /* read prefixes, then write paths, each NUL-terminated */
static PSET g_set[NSET];
/* IOCTL 9: paths a process may write in addition, given by a process that is not registered (a sandbox broker). Kept by Win32
 * process id, so a grant may come before the process registers; gone with the process. */
#define NGR 48
typedef struct { DWORD pid; WORD n, path[262]; } GRANT;
static GRANT g_gr[NGR];

DWORD __declspec(naked) __cdecl k_InstallHook(IFSHOOK fn) { VxDJmp(IFSMgr, InstallFileSystemApiHook) }
DWORD __declspec(naked) __cdecl cur_proc(void)
{
	_asm push ebx
	_asm push ecx
	_asm push edx
	_asm push esi
	_asm push edi
	_asm push ebp
	VxDCall(VWIN32, GetCurrentProcessHandle)
	_asm pop ebp
	_asm pop edi
	_asm pop esi
	_asm pop edx
	_asm pop ecx
	_asm pop ebx
	_asm ret
}

static DWORD flags_irq(void)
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
static void restore_irq(DWORD f) { if (f & 0x200) { _asm sti } }

static void evt(DWORD kind, DWORD cur, DWORD a, DWORD b)
{
	DWORD f = flags_irq(); EVT *e = &g_evt[g_eseq % NEVT];
	e->seq = g_eseq++; e->kind = kind; e->cur = cur; e->a = a; e->b = b;
	restore_irq(f);
}
/* ---- version 3: one thread at a time installs hooks.
 * IFSMgr_InstallFileSystemApiHook blocks. While the first process to register waited in it, a second one found "no hook yet" and installed the
 * same function again: its previous hook was then itself, the next file operation called it without end, the ring-0 stack overflowed and
 * the machine restarted (triple fault; memory after the stop: *g_prev == ifs_hook, stacks full of its return address, two hook_on
 * events in a row; probes/sbxtoggle.c does it in seconds). Chromium registers several processes at once all the time. */
static volatile DWORD g_busy;
static DWORD g_stay;                                   /* hooks are installed: the driver must not be unloaded */
static void nap(DWORD ms)
{
	_asm {
		pushad
		mov eax, ms
		VMMCall(Time_Slice_Sleep)
		popad
	}
}
static int hk_try(void) { DWORD f = flags_irq(), got = !g_busy; if (got) g_busy = 1; restore_irq(f); return (int)got; }
static void hk_lock(void) { while (!hk_try()) nap(1); }
static void hk_unlock(void) { g_busy = 0; }
static int memcmp_k(const BYTE *a, const char *b, int n) { int i; for (i = 0; i < n; i++) if (a[i] != (BYTE)b[i]) return 1; return 0; }
static REG *reg_find(DWORD p)
{
	DWORD i;
	for (i = 0; i < NREG; i++) if (g_reg[i].proc && g_reg[i].proc == p) return &g_reg[i];
	return 0;
}

static void log_add(DWORD proc, DWORD extra, int fn, int verdict, WORD opt, BYTE flags, BYTE drive, const WORD *path, int plen)
{
	DWORD f = flags_irq(), i;
	LOGE *e = &g_log[g_seq % NLOG];
	int s, k;
	e->seq = g_seq++;
	restore_irq(f);
	e->proc = proc; e->extra = extra; e->fn = (BYTE)fn; e->verdict = (BYTE)verdict; e->opt = opt; e->flags = flags; e->drive = drive; e->pad = 0;
	s = plen > 43 ? plen - 43 : 0;
	for (k = 0, i = s; (int)i < plen; i++, k++) e->path[k] = path[i] < 0x80 ? (char)path[i] : '?';
	e->path[k] = 0;
}

/* "C:\A\B" (uppercase) from the drive and IFSMgr's parsed path; length in WCHARs, -1 if too long */
static int full_path(int drive, BYTE *pp, WORD *out, int max)
{
	WORD total, *pe, len, i, n = 0;
	BYTE *p, *end;
	if (drive < 1 || drive > 26 || !pp) return -1;
	out[n++] = (WORD)('A' + drive - 1); out[n++] = ':';
	total = *(WORD *)pp;
	p = pp + 4; end = pp + total;
	if (p >= end) out[n++] = '\\';
	while (p < end) {
		pe = (WORD *)p; len = pe[0];
		if (len < 2) return -1;
		if (n + 1 + (len - 2) / 2 >= max) return -1;
		out[n++] = '\\';
		for (i = 0; i < (len - 2) / 2; i++) { WORD c = pe[1 + i]; if (c >= 'a' && c <= 'z') c -= 32; out[n++] = c; }
		p += len;
	}
	out[n] = 0;
	return n;
}

static const WORD *pfx_next(const WORD *s) { while (*s) s++; return s + 1; }

static int read_ok(const PSET *ps, const WORD *path, int n)
{
	const WORD *s = ps->pfx; DWORD i; int k, l;
	for (i = 0; i < ps->nread; i++, s = pfx_next(s)) {
		for (l = 0; s[l]; l++) ;
		if (l >= 2 && s[l - 1] == '*' && s[l - 2] == '\\') {          /* files directly in the folder */
			if (n <= l - 1) continue;
			for (k = 0; k < l - 1 && path[k] == s[k]; k++) ;
			if (k < l - 1) continue;
			for (k = l - 1; k < n && path[k] != '\\'; k++) ;
			if (k == n) return 1;
			continue;
		}
		if (l && s[l - 1] == '\\' && n == l - 1) {                    /* the folder itself */
			for (k = 0; k < n && path[k] == s[k]; k++) ;
			if (k == n) return 1;
		}
		if (n < l) continue;
		for (k = 0; k < l && path[k] == s[k]; k++) ;
		if (k == l) return 1;
	}
	return 0;
}
static int pfx_ok(const WORD *s, int l, const WORD *path, int n);
static int write_ok(const PSET *ps, const WORD *path, int n)
{
	const WORD *s = ps->pfx; DWORD i; int k;
	for (i = 0; i < ps->nread; i++) s = pfx_next(s);
	for (i = 0; i < ps->nwrite; i++, s = pfx_next(s)) {
		int l, st;
		for (l = 0; s[l]; l++) ;
		if (l > 3 && s[l - 1] == '\\') { if (pfx_ok(s, l, path, n)) return 1; continue; }   /* a folder and everything below */
		for (st = 0; st < l && s[st] != '*'; st++) ;
		if (st == l) {                                                        /* an exact path */
			for (k = 0; k < n && path[k] == s[k]; k++) ;
			if (k == n && s[n] == 0) return 1;
			continue;
		}
		/* "<folder>\KEX*.LOG": head before the star, tail after it, no backslash in between */
		if (n < l - 1) continue;
		for (k = 0; k < st && path[k] == s[k]; k++) ;
		if (k < st) continue;
		for (k = 0; k < l - st - 1 && path[n - 1 - k] == s[l - 1 - k]; k++) ;
		if (k < l - st - 1) continue;
		for (k = st; k < n - (l - st - 1) && path[k] != '\\'; k++) ;
		if (k == n - (l - st - 1)) return 1;
	}
	return 0;
}

/* s (l characters) covers path: "C:\X\" the folder and everything below, else exactly */
static int pfx_ok(const WORD *s, int l, const WORD *path, int n)
{
	int k, m = l;
	if (l > 3 && s[l - 1] == '\\') { if (n == l - 1) m = l - 1; else if (n < l) return 0; }
	else if (n != l) return 0;
	for (k = 0; k < m && path[k] == s[k]; k++) ;
	return k == m;
}
static int grant_ok(DWORD pid, const WORD *path, int n)
{
	DWORD i;
	for (i = 0; i < NGR; i++) if (g_gr[i].pid == pid && pfx_ok(g_gr[i].path, g_gr[i].n, path, n)) return 1;
	return 0;
}
static DWORD do_grant(DWORD *in, DWORD cb)
{
	const WORD *w = (const WORD *)(in + 1); DWORD n, max, i, f; GRANT *g = 0;
	if (cb < 4 + 8 || !in[0] || (in[0] < 0x80000000UL)) return 87;
	if (reg_find(cur_proc())) return 5;                                                /* never from a registered process */
	max = (cb - 4) / 2;
	for (n = 0; n < max && w[n]; n++) ;
	if (n == max || n < 4 || n > 260 || w[1] != ':' || w[2] != '\\') return 87;
	for (i = 0; i < n; i++) if (w[i] == '*') return 87;
	if (grant_ok(in[0], w, (int)n)) return 0;
	f = flags_irq();
	for (i = 0; i < NGR; i++) if (!g_gr[i].pid) { g = &g_gr[i]; break; }
	if (g) { for (i = 0; i <= n; i++) g->path[i] = w[i]; g->n = (WORD)n; g->pid = in[0]; }
	restore_irq(f);
	evt(21, cur_proc(), in[0], g ? n : 0xFFFFFFFFUL);
	return g ? 0 : 8;
}

/* 0 allow, 1 would deny (audit), 2 deny */
static int judge(REG *r, int fn, int drive, BYTE *pir, DWORD proc)
{
	WORD path[262]; int n, wr, verdict = 0;
	BYTE fl = pir[4]; WORD opt = *(WORD *)(pir + 0x18);
	BYTE *pp = *(BYTE **)(pir + 0x0C);
	switch (fn) {
	case FN_OPEN:       wr = (fl & 7) == 1 || (fl & 7) == 2 || (opt & 0x12); break;   /* write access, or create / replace */
	case FN_DELETE: case FN_RENAME: wr = 1; break;
	case FN_DIR:        wr = fl == 0 || fl == 1; break;                                /* CREATE_DIR, DELETE_DIR */
	case FN_FILEATTRIB: wr = (fl & 1) != 0; break;                                     /* SET_* are odd */
	case FN_SEARCH: case FN_FINDOPEN: wr = 0; break;
	case 45:                                                                            /* IFSFN_DASDIO: direct disk access (int 21h 7305h, int 25h/26h) */
	case 42:                                                                            /* IFSFN_IOCTL16DRIVE: block device IOCTL (int 21h 44xxh) */
		if (fn == 42 && !(fl == 4 || fl == 5 || fl == 0x0D || fl == 0x11)) {
			return 0;
		}
		verdict = (r->flags & F_DIOC) ? ((r->flags & F_ENFORCE) ? 2 : 1) : 0;
		log_add(proc, 0, fn, verdict, opt, fl, (BYTE)drive, (const WORD *)L"DISK", 4);
		return verdict;
	default: return 0;                                                                  /* handle-based: allowed */
	}
	n = full_path(drive, pp, path, 260);
	if (n < 0) { path[0] = '?'; path[1] = 0; n = 1; }
	if (wr && (r->flags & F_WRITE) && (n == 1 || (!write_ok(&g_set[r->set], path, n) && !grant_ok(r->pid, path, n)))) verdict = 1;
	if (!wr && (r->flags & F_READ) && (n == 1 || !read_ok(&g_set[r->set], path, n))) verdict = 1;
	if (verdict && (r->flags & F_ENFORCE)) verdict = 2;
	if (verdict) log_add(proc, 0, fn, verdict, opt, fl, (BYTE)drive, path, n);
	if (fn == FN_RENAME && !verdict && (r->flags & F_WRITE)) {
		BYTE *pp2 = *(BYTE **)(pir + 0x10);                                              /* the new name */
		if ((n = full_path(drive, pp2, path, 260)) < 0 || (!write_ok(&g_set[r->set], path, n) && !grant_ok(r->pid, path, n))) verdict = (r->flags & F_ENFORCE) ? 2 : 1;
	}
	return verdict;
}

static int __cdecl ifs_hook(void *fsd, int fn, int drive, int restype, int cp, BYTE *pir)
{
	if (g_nreg && pir) {
		DWORD p = cur_proc(); REG *r = reg_find(p);
		if (r && judge(r, fn, drive, pir, p) == 2) { *(WORD *)(pir + 0x1A) = 5; return 5; }   /* ERROR_ACCESS_DENIED */
	}
	{   /* called between IFSMgr linking the hook in and telling us what comes next: wait for that */
		IFSHOOK *prev; DWORD n = 0;
		while (!(prev = g_prev)) { if (++n > 3000) { if (pir) *(WORD *)(pir + 0x1A) = 5; return 5; } nap(1); }
		return (*prev)(fsd, fn, drive, restype, cp, pir);
	}
}


/* ---------------------------------------------------------------- descriptors (GDT/LDT read with sgdt/sldt) */
static int desc_of(WORD sel, DWORD *base, BYTE *attr)
{
	BYTE g[8]; DWORD gb, tb; WORD ldt = 0; BYTE *d;
	_asm {
		lea eax, g
		sgdt [eax]
		sldt ldt
	}
	gb = *(DWORD *)(g + 2);
	if (sel & 4) {
		d = (BYTE *)(gb + (ldt & ~7));
		tb = d[2] | (d[3] << 8) | (d[4] << 16) | ((DWORD)d[7] << 24);
	} else tb = gb;
	d = (BYTE *)(tb + (sel & ~7));
	*base = d[2] | (d[3] << 8) | (d[4] << 16) | ((DWORD)d[7] << 24);
	*attr = d[6];
	return 1;
}

/* ---------------------------------------------------------------- int 31h (DPMI) from registered processes
 * Windows 98's IDT entry 31h is a 16-bit trap gate to the system VM's protected-mode vector: from 32-bit flat code it
 * pushes only IP (16 bits), so the caller can never be returned to - sbxprobe A14 hangs all of Windows that way. While
 * a process is registered the vector points at a VMM callback first: a 16-bit caller (Windows' own 16-bit code doing
 * work for the process) continues to the previous vector unchanged; a 32-bit caller in a registered process with F_I31
 * is ended - it resumes at a supervisor address and gets an access violation, as NT raises one for int 31h. */
static DWORD g_cb31, g_old31_sel, g_old31_off, g_i31_on;
DWORD __stdcall i31_judge(BYTE *crs)
{
	DWORD p, sbase, cbase, lin; BYTE sattr, cattr; WORD ip, cs, fl; REG *r;
	if (!g_nreg) return 0;
	p = cur_proc(); r = reg_find(p);
	if (!r) return 0;
	desc_of(*(WORD *)(crs + 0x34), &sbase, &sattr);
	lin = sbase + ((sattr & 0x40) ? *(DWORD *)(crs + 0x30) : (*(DWORD *)(crs + 0x30) & 0xFFFF));
	ip = *(WORD *)lin; cs = *(WORD *)(lin + 2); fl = *(WORD *)(lin + 4);
	desc_of(cs, &cbase, &cattr);
	evt(7, p, ((DWORD)cs << 16) | ip, *(DWORD *)(crs + 0x1C) & 0xFFFF);
	if (!(cattr & 0x40) || !(r->flags & F_I31)) return 0;           /* 16-bit caller, or not refused */
	if (r->kill) {
		/* the process's own end routine (kexnt: TerminateProcess with STATUS_ACCESS_VIOLATION), given at registration */
		*(DWORD *)(crs + 0x30) += 6;
		*(WORD *)(crs + 0x28) = cs;
		*(DWORD *)(crs + 0x24) = r->kill;
		*(DWORD *)(crs + 0x2C) = (*(DWORD *)(crs + 0x2C) & 0xFFFF0000UL) | fl;
	} else {
		/* none (an inherited registration of a program without kexnt): the thread comes back here for good - it can
		 * never return to the int 31h anyway - until its process is ended (job kill-on-close, TerminateProcess) */
		*(WORD *)(crs + 0x28) = (WORD)(g_cb31 >> 16);
		*(DWORD *)(crs + 0x24) = g_cb31 & 0xFFFF;
	}
	evt(8, p, ((DWORD)cs << 16) | ip, 0);
	return 1;
}
void __declspec(naked) i31_cb(void)
{
	_asm {
		pushad
		push ebp
		call i31_judge
		test eax, eax
		popad
		jnz done
		mov ecx, g_old31_sel
		mov edx, g_old31_off
		VMMCall(Simulate_Far_Jmp)
	done:
		ret
	}
}
static void i31_on(void)
{
	DWORD cb = g_cb31, sel = 0, off = 0;
	if (g_i31_on) return;
	if (!cb) {
		_asm {
			push esi
			push edx
			mov esi, offset i31_cb
			xor edx, edx
			VMMCall(Allocate_PM_Call_Back)
			jc nocb
			mov cb, eax
		nocb:
			pop edx
			pop esi
		}
		if (!cb) return;
		g_cb31 = cb;
	}
	_asm {
		push ebx
		mov eax, 31h
		VMMCall(Get_PM_Int_Vector)
		movzx ecx, cx
		mov sel, ecx
		mov off, edx
		pop ebx
	}
	g_old31_sel = sel; g_old31_off = off;
	_asm {
		push ebx
		mov eax, 31h
		mov ecx, cb
		shr ecx, 16
		mov edx, cb
		and edx, 0FFFFh
		VMMCall(Set_PM_Int_Vector)
		pop ebx
	}
	g_i31_on = 1;
	evt(9, 0, (sel << 16) | (off & 0xFFFF), cb);
}
static void i31_off(void)
{
	DWORD sel = 0, off = 0, cb = g_cb31, os = g_old31_sel, oo = g_old31_off;
	if (!g_i31_on) return;
	_asm {
		push ebx
		mov eax, 31h
		VMMCall(Get_PM_Int_Vector)
		movzx ecx, cx
		mov sel, ecx
		mov off, edx
		pop ebx
	}
	if (sel != (cb >> 16) || (off & 0xFFFF) != (cb & 0xFFFF)) { evt(10, 0, sel, off); return; }   /* hooked after us: stay, pass through */
	_asm {
		push ebx
		mov eax, 31h
		mov ecx, os
		mov edx, oo
		VMMCall(Set_PM_Int_Vector)
		pop ebx
	}
	g_i31_on = 0;
}

/* ---------------------------------------------------------------- DeviceIoControl (Directed_Sys_Control W32_DEVICEIOCONTROL) */
static DWORD g_prev_dsc, g_dsc_on;
DWORD __stdcall dioc_judge(BYTE *ddb, struct DIOCParams *dp)
{
	DWORD p, n0, n1; REG *r;
	p = cur_proc(); r = reg_find(p);
	if (!r || !ddb) return 0;
	n0 = *(DWORD *)(ddb + 12); n1 = *(DWORD *)(ddb + 16);
	evt(11, p, n0, dp ? dp->dwIoControlCode : 0xFFFFFFFF);
	if (!memcmp_k(ddb + 12, "KEXALIAS", 8) || !memcmp_k(ddb + 12, "KXSBX   ", 8) || !memcmp_k(ddb + 12, "KXSSE3  ", 8)) return 0;
	if (!(r->flags & F_DIOC) || !(r->flags & F_ENFORCE)) return 0;
	evt(12, p, n0, n1);
	return 5;
}
void __declspec(naked) dsc_hook(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_prev_dsc]
	real:
		cmp eax, W32_DEVICEIOCONTROL
		jne chain
		cmp dword ptr g_nreg, 0
		je chain
		pushad
		push esi
		push ecx
		call dioc_judge
		test eax, eax
		popad
		jz chain
		mov eax, 5
		clc
		ret
	chain:
		jmp dword ptr [g_prev_dsc]
	}
}
static void dsc_on(void)
{
	DWORD prev = 0;
	if (g_dsc_on) return;
	_asm {
		pushfd
		cli
		push esi
		mov eax, 00010147h
		mov esi, offset dsc_hook
		VMMCall(Hook_Device_Service)
		jc nohook
		mov prev, esi
		mov g_prev_dsc, esi
	nohook:
		pop esi
		popfd
	}
	if (prev) g_dsc_on = 1;
	evt(13, 0, prev, 0);
}
static void dsc_off(void)
{
	DWORD ok = 0;
	if (!g_dsc_on) return;
	_asm {
		push esi
		mov eax, 00010147h
		mov esi, offset dsc_hook
		VMMCall(Unhook_Device_Service)
		jc nounhook
		mov ok, 1
	nounhook:
		pop esi
	}
	if (ok) g_dsc_on = 0;
	evt(14, 0, ok, 0);
}

/* ---------------------------------------------------------------- registry (VMM _Reg* services, Hook_Device_Service)
 * Every Win32 registry call of Windows 98 ends in these VMM services. For a registered process: F_REGWRITE refuses
 * create / delete / set; F_REGREAD refuses opening keys and reading through the predefined roots (HKEY_LOCAL_MACHINE
 * ...); a key the process opened before its registration stays usable, as a handle does on NT. */
#define NRSVC 10
static const DWORD g_rsvc[NRSVC] = { 0x00010148UL, 0x0001014AUL, 0x0001014BUL, 0x0001014CUL, 0x0001014DUL, 0x0001014EUL, 0x0001014FUL, 0x00010150UL, 0x00010151UL, 0x00010152UL };
static const BYTE g_rkind[NRSVC] = { 1, 0, 0, 2, 1, 0, 0, 2, 2, 0 };
static DWORD g_rprev[NRSVC], g_reg_on, *g_hook_slot, g_reg_stuck;

/* VMM's Win32 service table (DDB + 38h): a registry call whose return address lies in one of its procedures (15h-byte
 * stubs, measured) came from a Win32 program (KERNEL32's registry functions); others come
 * from VxDs working in the thread (VCOMM reading its port aliases ...) and are never refused - a refused registry read
 * inside a VxD can leave it waiting for good. */
static DWORD vmm_ddb(void);
static int w32_origin(DWORD ret)
{
	DWORD *t = *(DWORD **)(vmm_ddb() + 0x38), n, i;
	if (!t) return 0;
	n = t[0];                                                   /* measured: {count, 0, then {procedure, parameters}} */
	for (i = 1; i <= n * 2 + 1 && i < 1024; i++) if (t[i] >= 0xC0000000UL && ret - t[i] < 0x15) return 1;   /* stubs are 15h bytes */
	return 0;
}
DWORD __stdcall reg_judge(DWORD idx, DWORD *args, DWORD ret)
{
	DWORD p = cur_proc(), k = g_rkind[idx], deny = 0; REG *r = reg_find(p);
	WORD w[44]; int n = 0; const char *sub;
	if (!r || !w32_origin(ret)) return 0;
	if (k == 0) deny = r->flags & F_REGWRITE;
	else if (args[0] == 0x80000006UL) deny = 0;                       /* HKEY_DYN_DATA: Windows 98's performance counters (kexnt's NT system information) */
	else if (k == 1) deny = r->flags & F_REGREAD;
	else deny = (r->flags & F_REGREAD) && (args[0] & 0xFFFFFFF0UL) == 0x80000000UL;
	sub = (k != 2 && idx != 8 && idx != 9 && idx != 6 && idx != 7) ? (const char *)args[1] : 0;
	if (idx == 5 || idx == 4) sub = (const char *)args[1];
	if (sub) { while (n < 43 && sub[n]) { w[n] = (BYTE)sub[n]; n++; } }
	if (deny) log_add(p, ret, 0x40 + idx, deny ? ((r->flags & F_ENFORCE) ? 2 : 1) : 0, 0, (BYTE)k, 0, w, n);
	return (deny && (r->flags & F_ENFORCE)) ? 5 : 0;
}
void __declspec(naked) rh_0(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_rprev + 0]
	real:
		cmp dword ptr g_nreg, 0
		je chain
		push dword ptr [esp]
		lea eax, [esp + 8]
		push eax
		push 0
		call reg_judge
		test eax, eax
		jz chain
		ret
	chain:
		jmp dword ptr [g_rprev + 0]
	}
}
void __declspec(naked) rh_1(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_rprev + 4]
	real:
		cmp dword ptr g_nreg, 0
		je chain
		push dword ptr [esp]
		lea eax, [esp + 8]
		push eax
		push 1
		call reg_judge
		test eax, eax
		jz chain
		ret
	chain:
		jmp dword ptr [g_rprev + 4]
	}
}
void __declspec(naked) rh_2(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_rprev + 8]
	real:
		cmp dword ptr g_nreg, 0
		je chain
		push dword ptr [esp]
		lea eax, [esp + 8]
		push eax
		push 2
		call reg_judge
		test eax, eax
		jz chain
		ret
	chain:
		jmp dword ptr [g_rprev + 8]
	}
}
void __declspec(naked) rh_3(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_rprev + 12]
	real:
		cmp dword ptr g_nreg, 0
		je chain
		push dword ptr [esp]
		lea eax, [esp + 8]
		push eax
		push 3
		call reg_judge
		test eax, eax
		jz chain
		ret
	chain:
		jmp dword ptr [g_rprev + 12]
	}
}
void __declspec(naked) rh_4(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_rprev + 16]
	real:
		cmp dword ptr g_nreg, 0
		je chain
		push dword ptr [esp]
		lea eax, [esp + 8]
		push eax
		push 4
		call reg_judge
		test eax, eax
		jz chain
		ret
	chain:
		jmp dword ptr [g_rprev + 16]
	}
}
void __declspec(naked) rh_5(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_rprev + 20]
	real:
		cmp dword ptr g_nreg, 0
		je chain
		push dword ptr [esp]
		lea eax, [esp + 8]
		push eax
		push 5
		call reg_judge
		test eax, eax
		jz chain
		ret
	chain:
		jmp dword ptr [g_rprev + 20]
	}
}
void __declspec(naked) rh_6(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_rprev + 24]
	real:
		cmp dword ptr g_nreg, 0
		je chain
		push dword ptr [esp]
		lea eax, [esp + 8]
		push eax
		push 6
		call reg_judge
		test eax, eax
		jz chain
		ret
	chain:
		jmp dword ptr [g_rprev + 24]
	}
}
void __declspec(naked) rh_7(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_rprev + 28]
	real:
		cmp dword ptr g_nreg, 0
		je chain
		push dword ptr [esp]
		lea eax, [esp + 8]
		push eax
		push 7
		call reg_judge
		test eax, eax
		jz chain
		ret
	chain:
		jmp dword ptr [g_rprev + 28]
	}
}
void __declspec(naked) rh_8(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_rprev + 32]
	real:
		cmp dword ptr g_nreg, 0
		je chain
		push dword ptr [esp]
		lea eax, [esp + 8]
		push eax
		push 8
		call reg_judge
		test eax, eax
		jz chain
		ret
	chain:
		jmp dword ptr [g_rprev + 32]
	}
}
void __declspec(naked) rh_9(void)
{
	_asm {
		jmp short real
		jmp dword ptr [g_rprev + 36]
	real:
		cmp dword ptr g_nreg, 0
		je chain
		push dword ptr [esp]
		lea eax, [esp + 8]
		push eax
		push 9
		call reg_judge
		test eax, eax
		jz chain
		ret
	chain:
		jmp dword ptr [g_rprev + 36]
	}
}
static void (*const g_rhook[NRSVC])(void) = { rh_0, rh_1, rh_2, rh_3, rh_4, rh_5, rh_6, rh_7, rh_8, rh_9 };
static void reg_on(void)
{
	DWORD i, id, hp, prev;
	if (g_reg_on || g_reg_stuck) return;
	for (i = 0; i < NRSVC; i++) {
		id = g_rsvc[i]; hp = (DWORD)g_rhook[i]; prev = 0;
		g_hook_slot = &g_rprev[i];
		_asm {
			pushfd
			cli
			push esi
			push ebx
			mov eax, id
			mov esi, hp
			VMMCall(Hook_Device_Service)
			jc nohook
			mov ebx, g_hook_slot
			mov [ebx], esi
		nohook:
			pop ebx
			pop esi
			popfd
		}
		prev = g_rprev[i];
		if (!prev) { evt(15, 0, id, 0); break; }
	}
	g_reg_on = i;
}
static void reg_off(void)
{
	DWORD i, id, hp;
	while (g_reg_on) {
		DWORD ok = 0;
		i = --g_reg_on; id = g_rsvc[i]; hp = (DWORD)g_rhook[i];
		_asm {
			push esi
			mov eax, id
			mov esi, hp
			VMMCall(Unhook_Device_Service)
			jc nounhook
			mov ok, 1
		nounhook:
			pop esi
		}
		if (!ok) { evt(21, 0, id, hp); g_reg_stuck = 1; }
	}
}

/* ---------------------------------------------------------------- DOS-level disk access (Hook_V86_Int_Chain)
 * Win32 code reaches DOS through VWIN32 (DeviceIoControl to VWIN32, VxDCall Int21Dispatch); VWIN32 runs the request as
 * a V86 interrupt in the calling thread. For a registered process with F_DIOC: absolute disk reads/writes (int 25h/26h),
 * BIOS disk (int 13h), FAT32 absolute disk access (int 21h 7305h) and the block-device IOCTLs of int 21h (4404h/4405h control data, 440Dh generic block IOCTL incl.
 * read/write track and format, 4411h) are refused with carry and error 5. Everything else passes on unchanged. */
static const BYTE g_v86n[4] = { 0x13, 0x25, 0x26, 0x21 };
static DWORD g_v86_on;
DWORD __stdcall v86_judge(DWORD n, BYTE *crs)
{
	DWORD p, ax; REG *r;
	if (!g_nreg) return 0;
	ax = *(DWORD *)(crs + 0x1C) & 0xFFFF;
	if (n == 0x21 && ax != 0x7305 && !((ax >> 8) == 0x44 && ((ax & 0xFF) == 4 || (ax & 0xFF) == 5 || (ax & 0xFF) == 0x0D || (ax & 0xFF) == 0x11))) return 0;
	p = cur_proc(); r = reg_find(p);
	if (!r) return 0;
	evt(17, p, n, ax);
	if (!(r->flags & F_DIOC) || !(r->flags & F_ENFORCE)) return 0;
	*(DWORD *)(crs + 0x2C) |= 1;                                   /* carry */
	*(DWORD *)(crs + 0x1C) = (*(DWORD *)(crs + 0x1C) & 0xFFFF0000UL) | 5;
	evt(18, p, n, ax);
	return 1;
}
void __declspec(naked) v86_hook(void)
{
	_asm {
		pushad
		push ebp
		push eax
		call v86_judge
		test eax, eax
		popad
		jz pass
		clc
		ret
	pass:
		stc
		ret
	}
}
static void v86_on(void)
{
	DWORD i, n;
	if (g_v86_on) return;
	for (i = 0; i < 4; i++) {
		n = g_v86n[i];
		_asm {
			push esi
			mov eax, n
			mov esi, offset v86_hook
			VMMCall(Hook_V86_Int_Chain)
			pop esi
		}
	}
	g_v86_on = 1;
}
static void v86_off(void)
{
	DWORD i, n;
	if (!g_v86_on) return;
	for (i = 0; i < 4; i++) {
		n = g_v86n[i];
		_asm {
			push esi
			mov eax, n
			mov esi, offset v86_hook
			VMMCall(Unhook_V86_Int_Chain)
			pop esi
		}
	}
	g_v86_on = 0;
}

static void hook_on(void)                              /* hk_lock held */
{
	g_stay = 1;
	if ((g_mask & 1) && !g_prev) g_prev = (IFSHOOK *)k_InstallHook(ifs_hook);
	if (g_mask & 2) i31_on();
	if (g_mask & 4) dsc_on();
	if (g_mask & 8) reg_on();
	if (g_mask & 16) v86_on();
	evt(19, 0, g_mask, 0);
}
/* The file-system hook stays: a file operation of another program may be between its check and the call of the next hook while the last
 * registered process ends. The Hook_Device_Service hooks (registry, Directed_Sys_Control) stay once installed: Windows 98's Unhook_Device_Service
 * refused them (measured: carry for all eleven), and hooking again over a hook still in place makes it call itself.
 * The V86 interrupt hooks stay as well. With nothing registered they compare one counter and pass the call on. */
static void hook_off(void)
{
	if (!hk_try()) return;                         /* somebody is registering: it stays */
	if (!g_nreg) { evt(20, 0, 0, 0); i31_off(); }
	hk_unlock();
}

static DWORD reg_locked(DWORD *in, DWORD cb)   /* hk_lock held: also for the choice of a free path set (reading the paths can block) */
{
	DWORD p = cur_proc(), i, f, need; REG *r = 0; const WORD *s, *end;
	if (cb < 20 || !p || !in[3]) return 87;
	if (reg_find(p)) { evt(3, p, 183, g_nreg); return 183; }                                                       /* ERROR_ALREADY_EXISTS */
	if (in[1] + in[2] > 64) return 87;
	/* DESTROY_PROCESS / CREATE_PROCESS name a process by its Win32 id; the hooks know it by VWIN32's handle. Measured on
	 * Windows 98 SE: handle XOR id is one value per boot. Checked here every time - a registration that breaks it is refused. */
	if (!g_obf) g_obf = p ^ in[3];
	else if ((p ^ in[3]) != g_obf) { evt(16, p, in[3], g_obf); return 1359; }                              /* ERROR_INTERNAL_ERROR */
	need = cb - 20;                                                                    /* this registration's paths */
	if (need > PFX_BYTES) return 87;
	s = (const WORD *)(in + 5); end = (const WORD *)((BYTE *)in + cb);
	for (i = 0; i < in[1] + in[2]; i++) { while (s < end && *s) s++; if (s >= end) return 87; s++; }
	need = (DWORD)(s - (const WORD *)(in + 5));                                        /* words used by the strings */
	{   /* an identical set in use, else a free one (a free set is read by no registration: filled outside the lock) */
		DWORD k, w; int same = -1, free = -1; const WORD *src = (const WORD *)(in + 5);
		for (k = 0; k < NSET && same < 0; k++) {
			if (!g_set[k].refs) { if (free < 0) free = (int)k; continue; }
			if (g_set[k].nread != in[1] || g_set[k].nwrite != in[2] || g_set[k].words != need) continue;
			for (w = 0; w < need && g_set[k].pfx[w] == src[w]; w++) ;
			if (w == need) same = (int)k;
		}
		if (same < 0) {
			if (free < 0) { evt(3, p, 8, g_nreg); return 8; }                          /* ERROR_NOT_ENOUGH_MEMORY */
			for (w = 0; w < need; w++) g_set[free].pfx[w] = src[w];
			g_set[free].nread = in[1]; g_set[free].nwrite = in[2]; g_set[free].words = need;
			same = free;
		}
		f = flags_irq();
		for (i = 0; i < NREG; i++) if (!g_reg[i].proc) { r = &g_reg[i]; break; }
		if (r) { r->proc = p; r->pid = in[3]; r->kill = in[4] < 0x80000000UL ? in[4] : 0; r->flags = in[0] & 255; r->how = 1; r->parent = 0; r->set = (DWORD)same; g_set[same].refs++; g_nreg++; }
		restore_irq(f);
	}
	evt(3, p, r ? 0 : 8, g_nreg);
	if (!r) return 8;
	hook_on();
	log_add(p, in[0], 0x80, 0, 0, 0, 0, (const WORD *)L"REGISTER", 8);
	return 0;
}
static DWORD do_register(DWORD *in, DWORD cb) { DWORD e; hk_lock(); e = reg_locked(in, cb); hk_unlock(); return e; }

static void sidt_get(BYTE *b)
{
	_asm {
		mov eax, b
		sidt [eax]
	}
}
static DWORD vmm_ddb(void)
{
	DWORD r = 0;
	_asm {
		push edi
		push ebx
		mov eax, 1
		xor edi, edi
		VMMCall(Get_DDB)
		mov r, ecx
		pop ebx
		pop edi
	}
	return r;
}
static DWORD do_diag(DWORD *out, DWORD cb)
{
	BYTE idtr[8]; DWORD base, *o = out, i, n = 0; WORD sel = 0; DWORD off = 0;
	if (cb < 64) return 0;
	sidt_get(idtr);
	base = *(DWORD *)(idtr + 2);
	o[0] = cur_proc(); o[1] = g_nreg; o[2] = g_prev != 0;
	o[3] = ((DWORD *)base)[0x21 * 2]; o[4] = ((DWORD *)base)[0x21 * 2 + 1];
	o[5] = ((DWORD *)base)[0x30 * 2]; o[6] = ((DWORD *)base)[0x30 * 2 + 1];
	o[7] = ((DWORD *)base)[0x31 * 2]; o[8] = ((DWORD *)base)[0x31 * 2 + 1];
	_asm {
		push ebx
		mov eax, 31h
		VMMCall(Get_PM_Int_Vector)
		mov sel, cx
		mov off, edx
		pop ebx
	}
	o[9] = sel; o[10] = off;
	for (i = 0; i < NREG && 11 + n * 4 + 3 < cb / 4; i++)
		if (g_reg[i].proc) { o[11 + n * 4] = g_reg[i].proc; o[12 + n * 4] = g_reg[i].flags; o[13 + n * 4] = g_reg[i].how; o[14 + n * 4] = g_reg[i].parent; n++; }
	return (11 + n * 4) * 4;
}

DWORD __stdcall KXSBX_ioctl(DWORD vm, struct DIOCParams *p)
{
	DWORD *in = (DWORD *)p->lpInBuffer, *out = (DWORD *)p->lpOutBuffer, n;
	switch (p->dwIoControlCode) {
	case DIOC_OPEN:
	case DIOC_CLOSEHANDLE:
		return 0;
	case 1:
		if (!out || p->cbOutBuffer < 4) return 87;
		out[0] = KXSBX_VERSION;
		if (p->lpcbBytesReturned) *(DWORD *)p->lpcbBytesReturned = 4;
		return 0;
	case 2:
		if (!in) return 87;
		return do_register(in, p->cbInBuffer);
	case 9:
		if (!in) return 87;
		return do_grant(in, p->cbInBuffer);
	case 3:
		if (!in || p->cbInBuffer < 4 || !out || p->cbOutBuffer < 8 + sizeof(LOGE)) return 87;
		{
			DWORD s = in[0], max = (p->cbOutBuffer - 8) / sizeof(LOGE), c = 0; LOGE *o = (LOGE *)(out + 2);
			if (g_seq > NLOG && s < g_seq - NLOG) s = g_seq - NLOG;
			while (s < g_seq && c < max) { o[c++] = g_log[s % NLOG]; s++; }
			out[0] = s; out[1] = c;
			if (p->lpcbBytesReturned) *(DWORD *)p->lpcbBytesReturned = 8 + c * sizeof(LOGE);
		}
		return 0;
	case 4:
		if (!out) return 87;
		n = do_diag(out, p->cbOutBuffer);
		if (!n) return 87;
		if (p->lpcbBytesReturned) *(DWORD *)p->lpcbBytesReturned = n;
		return 0;
	case 6:
		if (!in || p->cbInBuffer < 4 || !out || p->cbOutBuffer < 8 + sizeof(EVT)) return 87;
		{
			DWORD s = in[0], max = (p->cbOutBuffer - 8) / sizeof(EVT), c = 0; EVT *o = (EVT *)(out + 2);
			if (g_eseq > NEVT && s < g_eseq - NEVT) s = g_eseq - NEVT;
			while (s < g_eseq && c < max) { o[c++] = g_evt[s % NEVT]; s++; }
			out[0] = s; out[1] = c;
			if (p->lpcbBytesReturned) *(DWORD *)p->lpcbBytesReturned = 8 + c * sizeof(EVT);
		}
		return 0;
	case 8:                                                          /* VMM's Win32 service table (diagnostics) */
		{
			DWORD d = vmm_ddb(), *t, i, m, want = (in && p->cbInBuffer >= 4) ? in[0] : 1;
			while (d && *(WORD *)(d + 6) != want) d = *(DWORD *)d;
			if (!d) return 2;
			t = *(DWORD **)(d + 0x38);
			if (!out || p->cbOutBuffer < 8 || !t) return 87;
			m = (p->cbOutBuffer - 8) / 4; out[0] = (DWORD)t; out[1] = t[0];
			for (i = 0; i < m && i < t[0] * 2; i++) out[2 + i] = t[1 + i];
			if (p->lpcbBytesReturned) *(DWORD *)p->lpcbBytesReturned = 8 + i * 4;
		}
		return 0;
	case 7:                                                          /* test: which hooks (only while nothing is registered) */
		if (!in || p->cbInBuffer < 4 || g_nreg) return 87;
		g_mask = in[0] & 63;
		return 0;
	case 5:
		if (!out || p->cbOutBuffer < 4) return 87;
		{ REG *r = reg_find(cur_proc()); out[0] = r ? r->flags | 0x80000000UL : 0; }
		if (p->lpcbBytesReturned) *(DWORD *)p->lpcbBytesReturned = 4;
		return 0;
	}
	return 50;
}

/* CREATE_PROCESS / DESTROY_PROCESS: EDX = the process handle (VWIN32's); logged with the current one */
void __stdcall KXSBX_proc_msg(DWORD msg, DWORD hp)
{
	DWORD cur = cur_proc(), f; REG *r;
	evt(msg == CREATE_PROCESS ? 1 : 2, cur, hp, g_nreg);
	if (msg == CREATE_PROCESS) {
		r = reg_find(cur);
		if (g_nreg) log_add(cur, hp, 0x81, 0, 0, r ? (BYTE)r->flags : 0, 0, (const WORD *)L"CREATE", 6);
		if (r && (r->flags & F_INHERIT) && hp && g_obf && !reg_find(hp ^ g_obf)) {
			DWORD i; f = flags_irq();
			for (i = 0; i < NREG; i++) if (!g_reg[i].proc) { g_reg[i].proc = hp ^ g_obf; g_reg[i].pid = hp; g_reg[i].kill = 0; g_reg[i].flags = r->flags; g_reg[i].how = 2; g_reg[i].parent = cur; g_reg[i].set = r->set; g_set[r->set].refs++; g_nreg++; break; }
			restore_irq(f);
			evt(4, cur, hp, g_nreg);
		}
	} else if (msg == DESTROY_PROCESS) {
		f = flags_irq();
		r = 0;
		{ DWORD i; for (i = 0; i < NREG; i++) if (g_reg[i].proc && g_reg[i].pid == hp) { r = &g_reg[i]; break; } }
		if (r) { if (g_set[r->set].refs) g_set[r->set].refs--; r->proc = 0; r->pid = 0; r->flags = 0; g_nreg--; }
		{ DWORD i; for (i = 0; i < NGR; i++) if (g_gr[i].pid == hp) g_gr[i].pid = 0; }
		restore_irq(f);
		if (r) { log_add(cur, hp, 0x82, 0, 0, 0, 0, (const WORD *)L"DESTROY", 7); hook_off(); }
	}
}

void __declspec(naked) KXSBX_control(void)
{
	_asm {
		cmp eax, W32_DEVICEIOCONTROL
		jnz not_ioctl
		push esi
		push ebx
		call KXSBX_ioctl
		clc
		ret
	not_ioctl:
		cmp eax, CREATE_PROCESS
		jz procmsg
		cmp eax, DESTROY_PROCESS
		jz procmsg
		cmp eax, SYS_DYNAMIC_DEVICE_EXIT
		jz dexit
		clc
		ret
	procmsg:
		pushad
		push edx
		push eax
		call KXSBX_proc_msg
		popad
		clc
		ret
	dexit:
		cmp dword ptr g_stay, 0
		jnz busy
		clc
		ret
	busy:
		stc
		ret
	}
}
