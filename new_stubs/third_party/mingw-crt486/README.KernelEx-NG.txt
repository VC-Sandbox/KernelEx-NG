MinGW-w64 C runtime start-up code, built for the i486 (KernelEx-NG build 153)
=============================================================================
Source: mingw-w64 (https://github.com/mingw-w64/mingw-w64), mingw-w64-crt at commit
9f56d8ee7001d98506c45ec5972281be7eff59d5 (2025-01-13) = the v13 development state that llvm-mingw 20250114 ships.
Files from mingw-w64-crt/crt, misc, stdio and include, UNCHANGED. Licence: see DISCLAIMER and DISCLAIMER.PD (public
domain / ZPL-style notices of the mingw-w64 runtime).

Why: the toolchains ship crt2.o, dllcrt2.o and libmingw32.a compiled for i686 (CMOV, long NOP 0F 1F); Windows 98 SE
also runs on a 486 and a Pentium, which cannot execute them. new_stubs/Makefile compiles these files with $(CPUFLAGS)
(-march=i486) into build/crt486/ and links every KernelEx-NG program and DLL that uses the C runtime with
-nostartfiles + crtexe.o/crtdll.o + libcrt486.a ahead of the toolchain libraries (CRT486_EXE / CRT486_DLL).
check_cpu486.py then proves that nothing older-CPU-unsafe came in from the other toolchain libraries.
Programs must keep -D__USE_MINGW_ANSI_STDIO=0: MinGW's own printf (libmingwex __mingw_pformat) is i686 code.
