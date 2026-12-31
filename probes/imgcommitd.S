/* imgcommitd.S - big DLL for imgcommit.c: gcc -shared -nostdlib -Wl,--image-base=0x20000000,-e,_ent@12 */
	.text
	.globl _ent@12
_ent@12: movl $1,%eax
	ret $12
	.p2align 12
	.rept 12288
	.long _dat
	.fill 1023,4,0x90909090
	.endr
	.section .rdata,"dr"
	.rept 4096
	.long _dat
	.fill 1023,4,0x11223344
	.endr
	.data
_dat:	.fill 2097152,4,0x55667788
	.bss
	.space 8388608
