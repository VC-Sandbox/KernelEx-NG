/* wavetone.S - WAVETONE.DRV: a wave-in device for Windows 98 that "records" a known signal. TEST ONLY, not part of the product.
 *
 * Virtual machines often have no sound card that can record under Windows 98 (QEMU's SB16 cannot). This is a complete 16-bit
 * installable driver (DriverProc + widMessage + mxdMessage, the Windows 3.1 / 95 driver interface): SYSTEM.INI [drivers]
 * wave1=wavetone.drv and mixer1=wavetone.drv. Everything above the driver (WINMM, MMSYSTEM, wave mapper, ACM) is the real thing.
 *
 * Signal, repeated every 10 s: 8 s of 440 Hz, then a 2 s sweep 400 -> 2000 Hz; peak 16384 (-6 dBFS). Samples are due by the clock
 * (timeGetTime), as on a sound card; samples due while the program has no buffer queued are lost and counted. On close
 * C:\WAVETONE.INI gets the counts. Formats: PCM, 8/16 bit, 1/2 channels, 4000-48000 Hz.
 *
 * GNU as (.code16) + wavetone.py, which makes the NE file. No 16-bit compiler needed.
 */
	.code16
	.intel_syntax noprefix

/* far call to an import; wavetone.py turns the fx_ labels into NE relocations */
	.macro FCALL mod, ord
	.byte 0x9a
	.globl fx_\mod\()_\ord\()_\@
fx_\mod\()_\ord\()_\@:
	.word 0xffff, 0
	.endm
/* ax = selector of the data segment */
	.macro DATASEG
	.byte 0xb8
	.globl ds_\@
ds_\@:
	.word 0xffff
	.endm

	.text
	.globl LibMain, WEP, DriverProc, widMessage, mxdMessage
LibMain:
	mov ax, 1
	retf
WEP:
	mov ax, 1
	retf 2

DriverProc:				/* id.d hdrvr.w msg.w lp1.d lp2.d */
	push bp
	mov bp, sp
	push ds
	DATASEG
	mov ds, ax
	mov ax, [bp+14]
	cmp ax, 1			/* DRV_LOAD */
	jne 1f
	push cs				/* touched at interrupt time: must never be paged out */
	FCALL KERNEL 191
	push ds
	FCALL KERNEL 191
	mov ax, 1
1:	cmp ax, 6
	jbe 2f
	cmp ax, 9
	je 2f
	cmp ax, 10
	je 2f
	xor ax, ax
	jmp 3f
2:	mov ax, 1
3:	xor dx, dx
	pop ds
	pop bp
	retf 16

/* ---------------------------------------------------------------- the device */
widMessage:				/* id.w msg.w user.d p1.d p2.d */
	push bp
	mov bp, sp
	push ds
	push es
	push esi
	push edi
	push ebx
	DATASEG
	mov ds, ax
	mov ax, [bp+18]
	cmp ax, 100			/* DRVM_INIT and the other driver-wide messages */
	jae ret0
	cmp ax, 50
	jb retns
	cmp ax, 60
	ja retns
	mov bx, ax
	sub bx, 50
	add bx, bx
	jmp word ptr cs:[bx+jtab]
jtab:	.word m_num, m_caps, m_open, m_close, retns, retns, m_add, m_start, m_stop, m_reset, m_pos

m_num:	mov ax, 1
	jmp out
retns:	mov ax, 8			/* MMSYSERR_NOTSUPPORTED: prepare/unprepare are then done by MMSYSTEM itself */
	jmp out
ret0:	xor ax, ax
out:	xor dx, dx
	pop ebx
	pop edi
	pop esi
	pop es
	pop ds
	pop bp
	retf 16

m_caps:	les di, [bp+10]
	mov cx, [bp+6]
	cmp word ptr [bp+8], 0		/* a device node instead of a size: p1 = MDEVICECAPSEX { cbSize, pCaps } */
	je 1f
	mov cx, es:[di]
	les di, es:[di+4]
1:	cmp cx, 44
	jbe 2f
	mov cx, 44
2:	mov si, offset caps
	cld
	rep movsb
	jmp ret0

m_open:	les bx, [bp+10]
	push dword ptr es:[bx+2]			/* lpFormat */
	pop si
	pop es
	cmp word ptr es:[si], 1
	jne badfmt
	mov ax, es:[si+2]
	dec ax
	cmp ax, 1
	ja badfmt
	mov edx, es:[si+4]
	cmp edx, 4000
	jb badfmt
	cmp edx, 48000
	ja badfmt
	mov cx, es:[si+14]
	cmp cx, 8
	je 1f
	cmp cx, 16
	jne badfmt
1:	inc ax
	test word ptr [bp+6], 1		/* WAVE_FORMAT_QUERY */
	jnz ret0
	cmp word ptr is_open, 0
	je 2f
	mov ax, 4			/* MMSYSERR_ALLOCATED */
	jmp out
badfmt:	mov ax, 32
	jmp out
2:	mov chans, ax
	mov rate, edx
	mov bits, cx
	shr cx, 3
	mul cx
	mov align, ax
	les bx, [bp+10]
	mov ax, es:[bx]
	mov hwave, ax
	mov eax, es:[bx+6]
	mov cbproc, eax
	mov eax, es:[bx+10]
	mov cbinst, eax
	mov ax, [bp+8]
	mov cbflags, ax
	xor eax, eax
	mov qhead, eax
	mov qtail, eax
	mov running, ax
	mov lost, eax
	mov nbufs, eax
	mov total, eax
	mov delivered, eax
	call signal_init
	push 20				/* ms */
	push 5
	push cs
	push offset tick
	pushd 0
	push 1				/* TIME_PERIODIC */
	FCALL MMSYSTEM 602
	mov timer, ax
	test ax, ax
	jnz 3f
	mov ax, 7			/* MMSYSERR_NOMEM */
	jmp out
3:	mov word ptr is_open, 1
	inc dword ptr opens
	mov ax, 0x3be			/* WIM_OPEN */
	xor ecx, ecx
	call notify
	jmp ret0

m_close:
	cmp dword ptr qhead, 0
	je 1f
	mov ax, 33			/* WAVERR_STILLPLAYING */
	jmp out
1:	mov word ptr running, 0
	push timer
	FCALL MMSYSTEM 603
	call report
	mov word ptr is_open, 0
	mov ax, 0x3bf			/* WIM_CLOSE */
	xor ecx, ecx
	call notify
	jmp ret0

m_add:	les bx, [bp+10]
	mov ax, es:[bx+16]
	test al, 2			/* WHDR_PREPARED */
	jnz 1f
	mov ax, 34
	jmp out
1:	test al, 16			/* WHDR_INQUEUE */
	jz 2f
	mov ax, 33
	jmp out
2:	and al, 0xfe
	or al, 16
	mov es:[bx+16], ax
	xor eax, eax
	mov es:[bx+8], eax
	mov es:[bx+24], eax
	mov eax, [bp+10]
	cli
	cmp dword ptr qhead, 0
	jne 3f
	mov qhead, eax
	jmp 4f
3:	les bx, qtail
	mov es:[bx+24], eax
4:	mov qtail, eax
	sti
	jmp ret0

m_start:
	cmp word ptr running, 0
	jne ret0
	FCALL MMSYSTEM 607
	cli
	mov word ptr t0, ax
	mov word ptr t0+2, dx
	mov dword ptr due, 0
	mov word ptr running, 1
	sti
	jmp ret0

m_stop:	cli
	cmp word ptr running, 0
	je 1f
	mov word ptr running, 0
	cmp dword ptr qhead, 0
	je 1f
	call done_one			/* the buffer being filled goes back with what it has */
1:	sti
	jmp ret0

m_reset:
	cli
	mov word ptr running, 0
1:	cmp dword ptr qhead, 0
	je 2f
	call done_one
	jmp 1b
2:	mov dword ptr delivered, 0
	sti
	jmp ret0

m_pos:	les bx, [bp+10]
	mov eax, delivered
	cmp word ptr es:[bx], 2		/* TIME_SAMPLES */
	je 1f
	mov word ptr es:[bx], 4		/* TIME_BYTES */
	movzx ecx, word ptr align
	mul ecx
1:	mov es:[bx+2], eax
	jmp ret0

/* ---------------------------------------------------------------- the mixer: DirectShow's capture filter has one input pin per
 * recording line, and programs refuse a device without any. "Recording" selects one of "Microphone" (the signal) and "Line In"
 * (silence); each has a volume that acts on the samples. */
mxdMessage:				/* id.w msg.w user.d p1.d p2.d */
	push bp
	mov bp, sp
	push ds
	push es
	push esi
	push edi
	push ebx
	DATASEG
	mov ds, ax
	cld
	les di, [bp+10]
	mov ax, [bp+18]
	cmp ax, 100
	jae ret0
	cmp ax, 8
	ja retns
	mov bx, ax
	add bx, bx
	jmp word ptr cs:[bx+xtab]
xtab:	.word retns, m_num, x_caps, ret0, ret0, x_line, x_ctls, x_get, x_set

x_caps:	mov cx, [bp+6]
	cmp cx, 46
	jbe 1f
	mov cx, 46
1:	mov si, offset mxcaps
	rep movsb
	jmp ret0

x_line:	mov al, [bp+6]
	and al, 15
	mov si, offset line_dst
	cmp al, 0			/* by destination */
	jne 1f
	cmp dword ptr es:[di+4], 0
	je x_copy
	jmp x_badl
1:	cmp al, 1			/* by source */
	jne 2f
	cmp dword ptr es:[di+4], 0
	jne x_badl
	mov si, offset line_mic
	cmp dword ptr es:[di+8], 0
	je x_copy
	mov si, offset line_lin
	cmp dword ptr es:[di+8], 1
	je x_copy
	jmp x_badl
2:	cmp al, 2			/* by line id */
	jne 3f
	mov eax, es:[di+12]
4:	cmp eax, [si+12]
	je x_copy
	add si, 168
	cmp si, offset line_end
	jb 4b
	jmp x_badl
3:	cmp al, 3			/* by component type */
	jne 5f
	mov eax, es:[di+24]
6:	cmp eax, [si+24]
	je x_copy
	add si, 168
	cmp si, offset line_end
	jb 6b
	jmp x_badl
5:	cmp al, 4			/* by target: is this mixer the one of that wave device? */
	jne x_badl
	cmp dword ptr es:[di+120], 2
	jne x_badl
	push di
	add di, 128
	mov si, offset caps
	mov cx, 6 + 21 + 1
	repe cmpsb
	pop di
	mov si, offset line_dst
	jne x_badl
x_copy:	mov cx, 166
	rep movsb
	jmp ret0
x_badl:	mov ax, 1024			/* MIXERR_INVALLINE */
	jmp out
x_badc:	mov ax, 1025			/* MIXERR_INVALCONTROL */
	jmp out

x_ctls:	xor cx, cx			/* controls copied */
	mov bx, es:[di+20]		/* offset of the next one */
	mov dh, [bp+6]
	and dh, 15
	mov si, offset ctl_mux
1:	cmp dh, 1
	je 2f
	mov eax, [si+148]		/* the line it belongs to */
	cmp eax, es:[di+4]
	jne 4f
	test dh, dh
	jz 3f
	mov eax, [si+8]			/* one by type */
	cmp eax, es:[di+8]
	jne 4f
	jmp 3f
2:	mov eax, [si+4]			/* one by id */
	cmp eax, es:[di+8]
	jne 4f
	mov eax, [si+148]
	mov es:[di+4], eax
3:	push cx
	push si
	push di
	push es
	les di, es:[di+20]
	mov di, bx
	mov cx, 148
	rep movsb
	mov bx, di
	pop es
	pop di
	pop si
	pop cx
	inc cx
4:	add si, 152
	cmp si, offset ctl_end
	jb 1b
	test cx, cx
	jz x_badc
	jmp ret0

/* details: ds:si = value of the control; the MUX has two booleans, a volume one number (cChannels 1 or 2) */
x_get:	mov eax, es:[di+4]
	mov cl, [bp+6]
	and cl, 15
	mov ebx, es:[di+8]		/* cChannels */
	les di, es:[di+20]
	cmp eax, 2
	ja x_badc
	test eax, eax
	jnz 2f
	cmp cl, 1
	je 1f
	mov eax, 1
	sub eax, sel
	stosd				/* microphone on? */
	mov eax, sel
	stosd
	jmp ret0
1:	mov si, offset mux_text
	mov cx, 144
	rep movsb
	jmp ret0
2:	mov si, ax
	shl si, 2
	mov eax, [si+vol-4]
3:	stosd
	dec bx
	jg 3b
	jmp ret0
x_set:	mov eax, es:[di+4]
	les di, es:[di+20]
	cmp eax, 2
	ja x_badc
	test eax, eax
	jnz 2f
	xor eax, eax
	cmp dword ptr es:[di], 0
	jne 1f
	cmp dword ptr es:[di+4], 0
	je 1f
	inc ax
1:	mov sel, eax
	jmp ret0
2:	mov si, ax
	shl si, 2
	movzx eax, word ptr es:[di]
	mov [si+vol-4], eax
	jmp ret0

/* ax = message, ecx = first parameter */
notify:	push dword ptr cbproc
	push cbflags
	push hwave
	push ax
	push dword ptr cbinst
	push ecx
	pushd 0
	FCALL MMSYSTEM 31
	ret

/* the first queued header is done */
done_one:
	les bx, qhead
	mov eax, es:[bx+24]
	mov ecx, qhead
	mov qhead, eax
	mov dword ptr es:[bx+24], 0
	and word ptr es:[bx+16], 0xffef
	or word ptr es:[bx+16], 1
	inc dword ptr nbufs
	mov ax, 0x3c0			/* WIM_DATA */
	jmp notify

/* ---------------------------------------------------------------- every 20 ms, at interrupt time */
tick:					/* id.w msg.w user.d dw1.d dw2.d */
	push ds
	push es
	pushad
	DATASEG
	mov ds, ax
	cmp word ptr running, 0
	je 9f
	cmp word ptr busy, 0
	jne 9f
	mov word ptr busy, 1
	FCALL MMSYSTEM 607
	shl edx, 16
	mov dx, ax
	sub edx, t0
	mov eax, edx
	mul dword ptr rate
	mov ecx, 1000
	div ecx				/* samples due since the start */
	mov ecx, eax
	sub ecx, due
	mov due, eax
	jz 8f
1:	push ecx
	call one_sample
	pop ecx
	cmp word ptr running, 0
	je 8f
	dec ecx
	jnz 1b
8:	mov word ptr busy, 0
9:	popad
	pop es
	pop ds
	retf 16

one_sample:
	call signal
	movsx eax, ax
	mov ecx, sel			/* the selected line's volume; nothing comes in at "Line In" */
	imul eax, dword ptr [ecx*4+vol]
	sar eax, 16
	test cx, cx
	jz 1f
	xor ax, ax
1:
	inc dword ptr total
	cmp dword ptr qhead, 0
	jne 1f
	inc dword ptr lost
	ret
1:	mov cx, chans
2:	push cx
	push ax
	cmp word ptr bits, 16
	je 3f
	mov al, ah
	add al, 128
	jmp 4f
3:	call putbyte
	mov al, ah
4:	call putbyte
	pop ax
	pop cx
	dec cx
	jnz 2b
	inc dword ptr delivered
	les bx, qhead
	mov eax, es:[bx+8]
	movzx edx, word ptr align
	add eax, edx
	cmp eax, es:[bx+4]
	jbe 5f
	call done_one
5:	ret

putbyte:				/* al -> the next byte of the first buffer; buffers may cross 64 KB */
	les bx, qhead
	movzx edi, word ptr es:[bx]
	add edi, es:[bx+8]
	inc dword ptr es:[bx+8]
	mov dx, es:[bx+2]
	mov ebx, edi
	shr ebx, 16
	shl bx, 3
	add dx, bx
	mov es, dx
	mov es:[di], al
	ret

/* ---------------------------------------------------------------- the signal */
signal_init:
	mov ecx, rate
	mov edx, 440
	xor eax, eax
	div ecx				/* 440 * 2^32 / rate */
	mov inc_tone, eax
	mov step, eax
	mov edx, 400
	xor eax, eax
	div ecx
	mov inc_sweep, eax
	mov edx, 1600
	xor eax, eax
	div ecx
	xor edx, edx
	lea ebx, [ecx+ecx]
	div ebx
	mov inc_inc, eax
	lea eax, [ecx*8]
	mov t_sweep, eax
	add eax, ebx
	mov t_end, eax
	xor eax, eax
	mov phase, eax
	mov tpos, eax
	ret
signal:					/* ax = the next sample; keeps nothing else */
	mov eax, tpos
	cmp eax, t_sweep
	jb 2f
	ja 1f
	mov ecx, inc_sweep
	mov step, ecx
1:	mov ecx, inc_inc
	add step, ecx
2:	inc eax
	cmp eax, t_end
	jb 3f
	mov ecx, inc_tone
	mov step, ecx
	xor eax, eax
3:	mov tpos, eax
	mov eax, phase
	mov ebx, eax
	add eax, step
	mov phase, eax
	shr ebx, 22
	add bx, bx
	mov ax, [bx+sine]
	ret

/* ---------------------------------------------------------------- C:\WAVETONE.INI, section "last" */
report:	mov si, offset rtab
1:	mov ax, [si]
	test ax, ax
	jz 2f
	mov bx, [si+2]
	mov eax, [bx]
	mov di, offset numend
3:	xor edx, edx
	mov ecx, 10
	div ecx
	add dl, '0'
	dec di
	mov [di], dl
	test eax, eax
	jnz 3b
	push ds
	push offset s_sec
	push ds
	push word ptr [si]
	push ds
	push di
	push ds
	push offset s_file
	FCALL KERNEL 129
	add si, 4
	jmp 1b
2:	ret

	.data
	.word 0, 0, 0, 0, 0, 0, 0, 0	/* the instance data area of a DGROUP */
caps:	.word 0xffff, 1, 0x100
	.ascii "KexNG test tone input"
	.fill 32-21, 1, 0
	.long 0xfff
	.word 2
mxcaps:	.word 0xffff, 1, 0x100
	.ascii "KexNG test tone mixer"
	.fill 32-21, 1, 0
	.long 0, 1
	.balign 4
/* MIXERLINE, 166 bytes + 2 */
line_dst:	.long 168-2, 0, 0xffffffff, 0xffff0000, 1, 0, 7, 2, 2, 1
	.ascii "Rec"
	.fill 13, 1, 0
	.ascii "Recording"
	.fill 55, 1, 0
	.long 2, 0
	.word 0xffff, 1, 0x100
	.ascii "KexNG test tone input"
	.fill 11, 1, 0
	.word 0
line_mic:	.long 168-2, 0, 0, 0, 0x80000001, 0, 0x1003, 1, 0, 1
	.ascii "Mic"
	.fill 13, 1, 0
	.ascii "Microphone"
	.fill 54, 1, 0
	.long 0, 0
	.word 0, 0, 0
	.fill 32, 1, 0
	.word 0
line_lin:	.long 168-2, 0, 1, 0x10000, 0x80000001, 0, 0x1002, 2, 0, 1
	.ascii "Line"
	.fill 12, 1, 0
	.ascii "Line In"
	.fill 57, 1, 0
	.long 0, 0
	.word 0, 0, 0
	.fill 32, 1, 0
	.word 0
line_end:
/* MIXERCONTROL, 148 bytes, + its line */
ctl_mux:	.long 148, 0, 0x70010001, 3, 2
	.ascii "Source"
	.fill 10, 1, 0
	.ascii "Recording source"
	.fill 48, 1, 0
	.long 0, 1, 0, 0, 0, 0
	.long 2, 0, 0, 0, 0, 0
	.long 0xffff0000
ctl_mic:	.long 148, 1, 0x50030001, 1, 0
	.ascii "Volume"
	.fill 10, 1, 0
	.ascii "Microphone volume"
	.fill 47, 1, 0
	.long 0, 65535, 0, 0, 0, 0
	.long 32, 0, 0, 0, 0, 0
	.long 0
ctl_lin:	.long 148, 2, 0x50030001, 1, 0
	.ascii "Volume"
	.fill 10, 1, 0
	.ascii "Line In volume"
	.fill 50, 1, 0
	.long 0, 65535, 0, 0, 0, 0
	.long 32, 0, 0, 0, 0, 0
	.long 0x10000
ctl_end:
mux_text:	.long 0, 0x1003
	.ascii "Microphone"
	.fill 54, 1, 0
	.long 0x10000, 0x1002
	.ascii "Line In"
	.fill 57, 1, 0
vol:	.long 65535, 65535
sel:	.long 0
rtab:	.word k_opens, opens, k_rate, rate, k_ch, chans, k_bits, bits, k_total, total, k_deliv, delivered, k_lost, lost, k_bufs, nbufs, k_sel, sel, k_vol, vol, 0
s_sec:	.asciz "last"
s_file:	.asciz "C:\\WAVETONE.INI"
k_opens: .asciz "opens"
k_rate:	.asciz "rate"
k_ch:	.asciz "channels"
k_bits:	.asciz "bits"
k_total: .asciz "samples_due"
k_deliv: .asciz "position_at_close"
k_lost:	.asciz "samples_lost_no_buffer"
k_sel:	.asciz "line_0mic_1linein"
k_vol:	.asciz "mic_volume"
k_bufs:	.asciz "buffers"
num:	.fill 12, 1, 0
numend:	.byte 0
	.balign 4
is_open: .word 0
running: .word 0
busy:	.word 0
timer:	.word 0
hwave:	.word 0
cbflags: .word 0
align:	.word 0
	.word 0
chans:	.long 0
bits:	.long 0
rate:	.long 0
cbproc:	.long 0
cbinst:	.long 0
qhead:	.long 0
qtail:	.long 0
t0:	.long 0
due:	.long 0
total:	.long 0
delivered: .long 0
lost:	.long 0
nbufs:	.long 0
opens:	.long 0
phase:	.long 0
step:	.long 0
tpos:	.long 0
t_sweep: .long 0
t_end:	.long 0
inc_tone: .long 0
inc_sweep: .long 0
inc_inc: .long 0
	.include "sine.inc"
