/*
 *  KernelEx - clang port (GPL v2)
 *
 *  Using an imported function inside an MSVC-style __asm block, e.g. "call dword ptr [SendMessageA]":
 *  VC6 assembles it as "call [__imp__SendMessageA@16]". clang instead loads the import slot address into a
 *  free register in front of the block, which silently clobbers registers the hand-written code relies on.
 *  With these macros the block names the import slot itself, so clang emits the same instruction as VC6
 *  (needs -fno-auto-import):
 *
 *      ASM_IMPORT(SendMessageA, 16)                  at file scope (16 = stdcall argument bytes)
 *      __asm { call dword ptr [IMP(SendMessageA)] }
 *
 *  tools/asmimpcheck.py finds any reference that still goes through a register.
 */
#ifndef __ASMIMP_H
#define __ASMIMP_H

#ifdef __clang__
#ifdef __cplusplus
#define ASM_IMPORT(name, argbytes) extern "C" void* kex_imp_##name __asm__("__imp__" #name "@" #argbytes);
#else
#define ASM_IMPORT(name, argbytes) extern void* kex_imp_##name __asm__("__imp__" #name "@" #argbytes);
#endif
#define IMP(name) kex_imp_##name
#else
#define ASM_IMPORT(name, argbytes)
#define IMP(name) name
#endif

#endif
