/*
 *  KernelEx
 *  Copyright (C) 2009, Xeno86
 *
 *  This file is part of KernelEx source code.
 *
 *  KernelEx is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published
 *  by the Free Software Foundation; version 2 of the License.
 *
 *  KernelEx is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with GNU Make; see the file COPYING.  If not, write to
 *  the Free Software Foundation, 675 Mass Ave, Cambridge, MA 02139, USA.
 *
 */

#include <windows.h>
#include "k32ord.h"
#include "kexcoresdk.h"
#include "kstructs.h"

/*
 * Design note:
 * 
 * We use last TLS slot (79) specially, storing there
 * a pointer to extended TLS slot table.
 */

#define __ASM_IS_L33T__

#define EXT_TLS_SIZE         1024
#define EXT_TLS_BITMAP_SIZE  ((EXT_TLS_SIZE - 1) / (8 * sizeof(DWORD)) + 1)

/* win95 port: the native TLS table differs - set by init_exttls(), proven on both systems (probes/k32lay):
 *                                   98/ME   95
 *   native TLS slots (TIB+88h)      80      64      (TlsGetValue: cmp ecx,50h / 40h)
 *   PDB+84h tlsInUseBits dwords     3       2       (TlsAlloc)
 *   TlsSlots in the TDB             +90h    +98h    (the TIB is at TDB+8 / TDB+10h)
 * tls_last is the last native slot, which holds the pointer to the extended table. */
static DWORD tls_last = 80 - 1;
static DWORD tls_bitmap_size = 3;
static DWORD tdb_tls_offs = 0x90;
static DWORD tls_total = 80 - 1 + EXT_TLS_SIZE;
static DWORD tls_ext_offs = (80 - 1) * 4 + 0x88;   /* TIB offset of slot tls_last */
#define TIB_TLS_SLOTS(tib)   ((LPVOID*) ((DWORD) (tib) + 0x88))

/* Process extended TLS bitmap. */
static DWORD ExtTlsBitmap[EXT_TLS_BITMAP_SIZE];

/* Pointer to TlsLock in kernel32. */
static CRITICAL_SECTION* TlsLock;
static CRITICAL_SECTION* k32lock;
static DWORD lasterror_offs;

static LPVOID* AllocExtTlsSlots()
{
	LPVOID* p;
	p = (LPVOID*) HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(LPVOID) * EXT_TLS_SIZE);
	if (!p) 
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
	return p;
}

static CRITICAL_SECTION* find_TlsLock()
{
	PROC pTlsAlloc = kexGetProcAddress(GetModuleHandle("KERNEL32"), "TlsAlloc");
	return *(CRITICAL_SECTION**)((DWORD) pTlsAlloc + 2);
}

/* initialization */
BOOL init_exttls(void)
{
	BOOL ret = FALSE;
	PDB98* pdb = get_pdb();
	DWORD GV = kexGetVersion();
	
	//offsets for GetLastError value differ 
	//between systems :(
	//we set them here
	if (GV == 0xc0000a04) //98
	{
		lasterror_offs = 0x60;
	}
	else if (GV == 0xc0005a04) //Me
	{
		lasterror_offs = 0x74;
	}
	else if ((GV & 0x8000ffff) == 0x80000004) //95 (win95 port)
	{
		lasterror_offs = 0x60;
		tls_last = 64 - 1;
		tls_bitmap_size = 2;
		tdb_tls_offs = 0x98;
		tls_total = tls_last + EXT_TLS_SIZE;
		tls_ext_offs = tls_last * 4 + 0x88;
	}
	else 
	{
		return FALSE;
	}

	//find TlsLock
	TlsLock = find_TlsLock();
	k32lock = (CRITICAL_SECTION*) kexGetK32Lock();

	_EnterSysLevel(TlsLock);

	//check if TLS index 79 (95: 63) free
	if (!(pdb->tlsInUseBits[tls_last / 32] & (1 << (tls_last % 32))))
	{
		//reserve TLS index 79 (95: 63)
		pdb->tlsInUseBits[tls_last / 32] |= (1 << (tls_last % 32)); 
		ret = TRUE;
	}

	_LeaveSysLevel(TlsLock);

	if (!ret)
		kexDebugPrint("init_exttls failed");

	return ret;
}

void detach_exttls(void)
{
	LPVOID* slots = TIB_TLS_SLOTS(get_tib()); /* win95 port: via the TIB, whose place in the TDB differs */
	LPVOID ext = slots[tls_last];
	if (ext)
	{
		HeapFree(GetProcessHeap(), 0, ext);
		slots[tls_last] = 0;
	}
}

/* MAKE_EXPORT TlsAlloc_new=TlsAlloc */
DWORD WINAPI TlsAlloc_new(void)
{
	PDB98* pdb;
	DWORD index = 0;
	int i;

	pdb = get_pdb();

	_EnterSysLevel(TlsLock);

	for (i = 0 ; i < (int) tls_bitmap_size ; i++, index += 32)
	{
		if (pdb->tlsInUseBits[i] == 0xffffffff)
			continue;

		for (int j = 0, a = 1 ; j < 32, index < tls_last ; j++, a <<= 1, index++)
		{
			if ((pdb->tlsInUseBits[i] & a) == 0)
			{
				pdb->tlsInUseBits[i] |= a;
				_LeaveSysLevel(TlsLock);
				return index;
			}
		}
	}

	for (i = 0 ; i < EXT_TLS_BITMAP_SIZE ; i++, index += 32)
	{
		if (ExtTlsBitmap[i] == 0xffffffff)
			continue;

		for (int j = 0, a = 1 ; j < 32, index < tls_total ; j++, a <<= 1, index++)
		{
			if ((ExtTlsBitmap[i] & a) == 0)
			{
				ExtTlsBitmap[i] |= a;
				_LeaveSysLevel(TlsLock);
				return index;
			}
		}
	}
	
	_LeaveSysLevel(TlsLock);

	SetLastError(ERROR_NO_MORE_ITEMS);
	return TLS_OUT_OF_INDEXES;
}

/* MAKE_EXPORT TlsFree_new=TlsFree */
BOOL WINAPI TlsFree_new(DWORD dwTlsIndex)
{
	int ret = 0;
	PDB98* pdb = get_pdb();

	_EnterSysLevel(k32lock);
	_EnterSysLevel(TlsLock);

	if (dwTlsIndex < tls_last)
	{
		int rem = dwTlsIndex % (sizeof(DWORD) * 8);
		int div = dwTlsIndex / (sizeof(DWORD) * 8);
		if (pdb->tlsInUseBits[div] & (1 << rem))
		{
			pdb->tlsInUseBits[div] &= ~(1 << rem);
			ret = 1;
		}
	}
	else if (dwTlsIndex < tls_total)
	{
		dwTlsIndex -= tls_last;
		int rem = dwTlsIndex % (sizeof(DWORD) * 8);
		int div = dwTlsIndex / (sizeof(DWORD) * 8);
		if (ExtTlsBitmap[div] & (1 << rem))
		{
			ExtTlsBitmap[div] &= ~(1 << rem);
			ret = 2;
		}
	}

	if (ret)
	{
		const NODE* thread;

		for (thread = pdb->ThreadList->firstNode ; thread != NULL ; thread = thread->next)
		{
			LPVOID* slots = (LPVOID*) ((DWORD) thread->data + tdb_tls_offs); /* win95 port */
			if (ret == 1)
				slots[dwTlsIndex] = NULL;
			else
			{
				LPVOID* ext = (LPVOID*) slots[tls_last];
				if (ext)
					ext[dwTlsIndex] = 0;
			}
		}
	}

	_LeaveSysLevel(TlsLock);
	_LeaveSysLevel(k32lock);

	if (!ret)
		SetLastError(ERROR_INVALID_PARAMETER);
	return (ret != 0);
}

#ifdef __ASM_IS_L33T__

/* MAKE_EXPORT TlsGetValue_new2=TlsGetValue */
__declspec(naked)
LPVOID WINAPI TlsGetValue_new2(DWORD dwTlsIndex)
{
__asm {
	mov     ecx, [esp+4] ;dwTlsIndex
	mov     edx, fs:18h // Thread Info Block
	cmp     ecx, tls_last
	jnb     __more
	mov     eax, [edx+ecx*4+88h]
__exit_no_error:
	mov     ecx, lasterror_offs
	mov     dword ptr [edx+ecx], NO_ERROR
__exit:
	retn    4
__more:
	cmp     ecx, tls_total
	jnb     __error
	mov     eax, tls_ext_offs
	mov     eax, [edx+eax]
	test    eax, eax
	jz      __exit_no_error
	sub     ecx, tls_last
	mov     eax, [eax+ecx*4]
	jmp     __exit_no_error
__error:
	mov     ecx, lasterror_offs
	mov     dword ptr [edx+ecx], ERROR_INVALID_PARAMETER
	xor     eax, eax
	jmp     __exit
	}
}

/* MAKE_EXPORT TlsSetValue_new2=TlsSetValue */
__declspec(naked)
BOOL WINAPI TlsSetValue_new2(DWORD dwTlsIndex, LPVOID lpTlsValue)
{
__asm {
	mov     ecx, [esp+4] ;dwTlsIndex
	mov     edx, fs:18h // Thread Info Block
	cmp     ecx, tls_last
	jnb     __more
	mov     eax, [esp+8] ;lpTlsValue
	mov     [edx+ecx*4+88h], eax
__exit_no_error:
	mov     eax, 1
__exit:
	retn    8
__more:
	cmp     ecx, tls_total
	jnb     __error
	mov     eax, tls_ext_offs
	mov     eax, [edx+eax]
	test    eax, eax
	jz      __alloc
__no_alloc:
	mov     edx, [esp+8] ;lpTlsValue
	sub     ecx, tls_last
	mov     [eax+ecx*4], edx
	jmp     __exit_no_error
__alloc:
	call    AllocExtTlsSlots
	test    eax, eax
	jz      __exit
	mov     ecx, fs:18h
	mov     edx, tls_ext_offs
	add     edx, ecx
	mov     [edx], eax
	mov     ecx, [esp+4] ;dwTlsIndex
	jmp     __no_alloc
__error:
	mov     ecx, lasterror_offs
	mov     dword ptr [edx+ecx], ERROR_INVALID_PARAMETER
	xor     eax, eax
	jmp     __exit
	}
}

#else //__ASM_IS_L33T__

/* C equivalent of the asm above (win95 port: TIB-relative like the asm, so it works with both TDB layouts) */
static inline void SetLastError_fast(BYTE* tib, DWORD error)
{
	*(DWORD*) (tib + lasterror_offs) = error;
}

LPVOID WINAPI TlsGetValue_new2(DWORD dwTlsIndex)
{
	BYTE* tib = (BYTE*) get_tib();
	LPVOID* slots = TIB_TLS_SLOTS(tib);

	if (dwTlsIndex < tls_last)
	{
		SetLastError_fast(tib, NO_ERROR);
		return slots[dwTlsIndex];
	}
	else if (dwTlsIndex < tls_total)
	{
		LPVOID* ext = (LPVOID*) slots[tls_last];
		SetLastError_fast(tib, NO_ERROR);
		if (ext)
			return ext[dwTlsIndex - tls_last];
		else
			return NULL;
	}
	else
	{
		SetLastError_fast(tib, ERROR_INVALID_PARAMETER);
		return NULL;
	}
}

BOOL WINAPI TlsSetValue_new2(DWORD dwTlsIndex, LPVOID lpTlsValue)
{
	BYTE* tib = (BYTE*) get_tib();
	LPVOID* slots = TIB_TLS_SLOTS(tib);

	if (dwTlsIndex < tls_last)
	{
		slots[dwTlsIndex] = lpTlsValue;
		return TRUE;
	}
	else if (dwTlsIndex < tls_total)
	{
		LPVOID* ext = (LPVOID*) slots[tls_last];
		if (!ext)
		{
			ext = AllocExtTlsSlots();
			if (!ext)
				return FALSE;
			slots[tls_last] = ext;
		}
		ext[dwTlsIndex - tls_last] = lpTlsValue;
		return TRUE;
	}
	else
	{
		SetLastError_fast(tib, ERROR_INVALID_PARAMETER);
		return FALSE;
	}
}

#endif

/* ORIGINAL UNALTERED FUNCTION AS REFERENCE
__declspec(naked)
LPVOID WINAPI TlsGetValue_new(DWORD dwTlsIndex)
{
__asm {
	mov     ecx, dwTlsIndex
	mov     edx, fs:18h // Thread Info Block
	cmp     ecx, 50h
	jnb     __error
	mov     eax, [edx+ecx*4+88h]
	mov     dword ptr [edx+60h], NO_ERROR
__exit:
	retn    4
__error:
	mov     dword ptr [edx+60h], ERROR_INVALID_PARAMETER //Me:[edx+74h]
	xor     eax, eax
	jmp     __exit
	}
}
*/

/* ORIGINAL UNALTERED FUNCTION AS REFERENCE
__declspec(naked)
BOOL WINAPI TlsSetValue_new(DWORD dwTlsIndex, LPVOID lpTlsValue)
{
__asm {
	mov     ecx, dwTlsIndex
	mov     edx, fs:18h // Thread Info Block
	cmp     ecx, 50h
	jnb     __error
	mov     eax, lpTlsValue
	mov     [edx+ecx*4+88h], eax
	mov     eax, 1
__exit:
	retn    8
__error:
	mov     dword ptr [edx+60h], ERROR_INVALID_PARAMETER //Me:[edx+74h]
	xor     eax, eax
	jmp     __exit
	}
}
*/
