/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  KERNEL32 4.00.950-1111 (Windows 95) keeps a few process and module database fields at other offsets than
 *  Windows 98/ME, whose layout kstructs.h describes. Proven from 95's own KERNEL32 code (MRFromHLib reads
 *  pExeMODREF at +94h, the import loop walks ImplicitImports from MODREF+20h, the PDB is allocated with 0C0h
 *  bytes) and checked field by field on the running system with probes/k32lay:
 *
 *      field                       98/ME    95
 *      PDB pExeMODREF              98h      94h
 *      PDB size (kex_storage)      0C4h     0C0h
 *      MODREF ImplicitImports      1Ch      20h
 *
 *  DefaultHeap, Flags, ParentPDB, MODREFList and the MODREF fields mteIndex, cImportedModules and ppdb are at
 *  the same offsets in both. The VxD enlarges the PDB and MODREF allocations so that kex_storage and the
 *  appsetting behind the import list exist in both layouts.
 */
#ifndef __K9XLAYOUT_H
#define __K9XLAYOUT_H

#include "kstructs.h"

/* set once by internals_init() before anything reads the structures */
extern bool is_win95;

inline MODREF*& pdb_exe_modref(PDB98* pdb)
{
	return *(MODREF**)((BYTE*) pdb + (is_win95 ? 0x94 : 0x98));
}

inline void*& pdb_kex_storage(PDB98* pdb)
{
	return *(void**)((BYTE*) pdb + (is_win95 ? 0xC0 : sizeof(PDB98)));
}

inline MODREF** mr_implicit_imports(MODREF* mr)
{
	return (MODREF**)((BYTE*) mr + (is_win95 ? 0x20 : 0x1C));
}

#endif
