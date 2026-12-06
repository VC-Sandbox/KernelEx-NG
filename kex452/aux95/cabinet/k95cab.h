/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  Decompressors of the cabinet formats (CAB) used by CABINET.DLL for Windows 95: MSZIP (deflate) and LZX. Plain
 *  C without Windows calls, so they are also built and checked on the build machine (aux95/cabinet/cabtest.c).
 */
#ifndef __K95CAB_H
#define __K95CAB_H

#include <stddef.h>
#include <string.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

/* MSZIP: each data block is "CK" + a deflate stream that may refer to the 32 KB before it (the previous block) */
typedef struct
{
	u8 window[32768 * 2];       /* history of the folder: the previous block, then the current one */
	unsigned hist;              /* bytes of history before the current block (0 or 32768) */
} mszip_state;

void mszip_reset(mszip_state* s);
/* in: the block's bytes (after nothing - "CK" included), out: its uncompressed bytes (outlen of them); 0 on success */
int mszip_block(mszip_state* s, const u8* in, unsigned inlen, u8* out, unsigned outlen);

/* MSZIP compression of one block (up to 32 KB) on its own: "CK" + deflate; returns the size written to out
   (at most n + 12 bytes) */
unsigned mszip_compress(const u8* in, unsigned n, u8* out, void* work);
#define MSZIP_WORK_SIZE ((32768 + 65536) * 2)

/* LZX: a folder is one LZX stream cut into data blocks of 32 KB output each */
typedef struct lzx_state lzx_state;

lzx_state* lzx_create(int window_bits, void* (*alloc)(unsigned long), void (*release)(void*));
void lzx_destroy(lzx_state* s);
void lzx_reset(lzx_state* s);
/* one data block: its compressed bytes in, outlen uncompressed bytes out; 0 on success */
int lzx_block(lzx_state* s, const u8* in, unsigned inlen, u8* out, unsigned outlen);

#endif
