# KernelEx-NG Phase 1 - cross-compile for i386 Win32 (Windows 98 SE) with MinGW-w64.
#   Debian/Ubuntu: sudo apt install gcc-mingw-w64-i686 binutils-mingw-w64-i686
#   Windows host : MSYS2 "mingw32" shell: pacman -S mingw-w64-i686-gcc make
# make            -> build/kexnt.dll + build/api-ms-win-*.dll
# make check      -> list exports of every built DLL (objdump)
CROSS   ?= i686-w64-mingw32-
CC      := $(CROSS)gcc
OBJDUMP := $(CROSS)objdump
NM      := $(CROSS)nm
DLLTOOL := $(CROSS)dlltool
# Build 153: i486 baseline - Windows 98 SE runs on a 486DX, so no CMOV/FCOMI/long NOP (P6), no CPUID/RDTSC/CMPXCHG8B
# (P5) outside cpu_ext.c's guarded helpers, no MMX/SSE; check_cpu486.py checks every shipped binary.
# -mtune=i686: the same instruction scheduling as build 152 (tuning only, no new instructions).
CPUFLAGS := -march=i486 -mtune=i686 -mno-mmx -mno-sse
# -fno-stack-protector/-nostdlib-like options keep msvcrt-only imports that exist on Win98.
CFLAGS  := -O2 $(CPUFLAGS) -D__USE_MINGW_ANSI_STDIO=0 -Wall -Wextra -Wno-unused-parameter -std=gnu99 \
           -fno-strict-aliasing -fno-stack-protector -fno-asynchronous-unwind-tables -D_WIN32_IE=0x0500
LDFLAGS := -shared -static-libgcc -Wl,--enable-stdcall-fixup -Wl,--subsystem,windows:4.0 \
           -Wl,--major-os-version,4 -Wl,--minor-os-version,0 -Wl,--file-alignment,4096 \
           -Wl,--section-alignment,4096 -Wl,--disable-dynamicbase -Wl,--disable-nxcompat \
           -Wl,--enable-reloc-section
# Keep .reloc: Win9x must relocate a DLL when its preferred base is taken (shared arena collisions).
LIBS    := -lkernel32 -ladvapi32
# GCC (MinGW-w64) or clang (llvm-mingw) both work; pick the matching runtime/flags.
IS_CLANG := $(shell $(CC) --version 2>/dev/null | grep -qi clang && echo 1)
ifeq ($(IS_CLANG),1)
LIBGCC     ?= -lclang_rt.builtins-i386
CRT_NOLOOP :=
else
LIBGCC     ?= -lgcc
CRT_NOLOOP := -fno-tree-loop-distribute-patterns
endif

B := build
# Folder with your Win10 SysWOW64 DLLs; ucrtbase.dll from it goes on the (private) test CD
WIN10_DLLS ?=
# Optional UCRT MinGW compiler for tests/ucrttest.c (see the ucrttest rule)
UCRT_CC ?=
UCRTTEST := $(if $(UCRT_CC),$(B)/ucrttest.exe)
# apisets.txt: api-ms-win-core/... -> kexnt/Win98/KernelEx; apisets_crt.txt: api-ms-win-crt-* -> genuine Win10 ucrtbase.dll
APISET_TABLES := apisets.txt apisets_ng.txt $(wildcard apisets_crt.txt)
export APISET_TABLES
APISETS := $(shell awk '!/^\#/ && NF==3 {print $$1}' $(APISET_TABLES) | sort -u)
APISET_DLLS := $(addprefix $(B)/,$(addsuffix .dll,$(APISETS)))

KEXNT_SRCS := kexnt.c cpu_ext.c chrome_ext.c ntreg_ext.c shm_ext.c sec_ext.c crashlog_ext.c pipe_ext.c sysdll_ext.c ntdll_ext.c kernel32_ext.c sync_ext.c fls_ext.c sysinfo_ext.c locale_ext.c peb_ext.c veh_ext.c loader_ext.c tls_ext.c reloc_ext.c mem_ext.c lockfile_ext.c dirhandle_ext.c ws_ext.c font_ext.c gdiguard_ext.c guard_gen.c prof_ext.c w10_ext.c msvcrt_ext.c proctime_ext.c nttoken_ext.c filever_ext.c secsid_ext.c stubfix_ext.c procspawn_ext.c knowndll_ext.c iocp_ext.c spi_ext.c dpapi_ext.c fview_ext.c wait_ext.c layered_ext.c hang_ext.c fpath_ext.c realos_ext.c filedlg_ext.c memstat_ext.c yield_ext.c res_ext.c gate_ext.c job_ext.c laa_ext.c installer_ext.c msicompat_ext.c fmtmsg_ext.c uini_ext.c actctx_ext.c net_ext.c ntldr_ext.c manifest_ext.c ntcrt_ext.c tpwork_ext.c gecko115_ext.c ntfacade_ext.c pid_ext.c assoc_ext.c taskdlg_ext.c fwdload_pic.c imgsec_ext.c ntcs_ext.c lsa_ext.c setupapi_ext.c env_ext.c climg_ext.c slip_ext.c sock_ext.c spool_ext.c rpc_ext.c nt61_ext.c bigheap_ext.c authsha2_ext.c sharedel_ext.c svc_ext.c cryptstr_ext.c link_ext.c ntupd_ext.c wintrust_ext.c kexnt_crt.c
KEXNT_OBJS := $(addprefix $(B)/,$(KEXNT_SRCS:.c=.o))
HDRS := $(wildcard *.h)
# Win98 SE reference DLLs (extracted from the CD CABs) used by "make verify".
WIN98_DLLS ?= $(HOME)/cd98

all: $(B)/kexnt.dll $(B)/kexver.dll $(APISET_DLLS) $(STUB_DLLS) $(B)/kextest.exe $(B)/vertest.exe $(B)/kexcfg.exe $(B)/kexroute.exe $(B)/kexsetup.exe $(B)/ucrtload.exe $(B)/kexdbg.exe $(B)/keximp.exe $(B)/kxlegacy.exe $(B)/kexdump.exe $(B)/chrvar.exe $(B)/thunktst.exe $(B)/sheet.dll $(B)/psapi.dll $(B)/userenv.dll $(B)/pidgen.dll $(B)/hal.dll $(B)/uxtheme.dll $(B)/wtsapi32.dll $(B)/kextls.dll $(B)/kexnotls.dll $(B)/sqltest.exe $(B)/kexaudio.dll $(UCRTTEST)

$(B):
	mkdir -p $@

# Build 153: MinGW CRT start-up code for i486 (third_party/mingw-crt486, mingw-w64 sources of the toolchain's version).
# The toolchains' own crt2.o/dllcrt2.o/libmingw32.a are built for i686 (CMOV, long NOPs): every program and DLL that
# links the C runtime takes these objects instead (-nostartfiles + libcrt486.a ahead of the toolchain libraries).
CRT486_SRC := third_party/mingw-crt486
CRT486_B   := $(B)/crt486
CRT486_LIBOBJS := $(addprefix $(CRT486_B)/,gccmain.o pesect.o pseudo-reloc.o pseudo-reloc-list.o tlssup.o tlsthrd.o tlsmcrt.o \
                  merr.o usermatherr.o mingw_matherr.o onexit_table.o invalid_parameter_handler.o _vscprintf.o cinitexe.o \
                  CRT_fp10.o crt_handler.o dllargv.o mingw_helpers.o natstart.o _newmode.o wildcard.o xncommod.o \
                  xtxtmode.o _initterm_e.o)
# crtexewin.o (main() for a program that only has WinMain) is not in the library: link it after the program's objects
CRT486_DEPS := $(CRT486_B)/crtexe.o $(CRT486_B)/crtexewin.o $(CRT486_B)/crtdll.o $(CRT486_B)/crtbegin.o $(CRT486_B)/crtend.o $(CRT486_B)/libcrt486.a
CRT486_EXE := -nostartfiles $(CRT486_B)/crtexe.o $(CRT486_B)/crtbegin.o $(CRT486_B)/libcrt486.a $(CRT486_B)/crtend.o
CRT486_DLL := -nostartfiles $(CRT486_B)/crtdll.o $(CRT486_B)/crtbegin.o $(CRT486_B)/libcrt486.a $(CRT486_B)/crtend.o
CRT486_CFLAGS := -O2 $(CPUFLAGS) -fno-stack-protector -fno-asynchronous-unwind-tables -std=gnu99 -w -D_CRTBLD \
                 -D_WIN32_WINNT=0x0f00 -D__MSVCRT_VERSION__=0x600 -D__USE_MINGW_ANSI_STDIO=0 -I$(CRT486_SRC)/include
$(CRT486_B):
	mkdir -p $@
$(CRT486_B)/invalid_parameter_handler.o $(CRT486_B)/_vscprintf.o $(CRT486_B)/_initterm_e.o: CRT486_X := -D__LIBMSVCRT__ -D__LIBMSVCRT_OS__
$(CRT486_B)/%.o: $(CRT486_SRC)/%.c | $(CRT486_B)
	$(CC) $(CRT486_CFLAGS) $(or $(CRT486_X),-D_SYSCRT=1 -DCRTDLL=1) -c $< -o $@
$(CRT486_B)/libcrt486.a: $(CRT486_LIBOBJS)
	rm -f $@ && $(CROSS)ar rcs $@ $^

$(B)/%.o: %.c $(HDRS) | $(B)
	$(CC) $(CFLAGS) -c $< -o $@

# -ffreestanding: stop GCC turning the strlen/strcmp loops back into calls to themselves.
$(B)/kexnt_crt.o: kexnt_crt.c | $(B)
	$(CC) $(CFLAGS) -ffreestanding -fno-builtin $(CRT_NOLOOP) -c $< -o $@

# Export table = every stdcall kex_<Name>@N in the objects, exported as <Name>, plus aliases.
$(B)/kexnt.def: $(KEXNT_OBJS) kexnt_alias.def
	{ echo "LIBRARY kexnt.dll"; echo "EXPORTS"; \
	  $(NM) -g --defined-only $(KEXNT_OBJS) | awk '$$3 ~ /^_kex_.*@[0-9]+$$/ { s = substr($$3, 2); n = s; \
	      sub(/^kex_/, "", n); sub(/@.*/, "", n); printf "    %s=%s\n", n, s }' | sort -u; \
	  grep -v '^;' kexnt_alias.def; echo "    get_api_table"; } > $@

# KernelEx api-library table (get_api_table): which exports the resolver publishes under KERNEL32/NTDLL.
$(B)/kexnt_apitable.c: $(B)/kexnt.def kexnt_targets.txt kexnt_cdecl.txt gen_apitable.py
	python3 gen_apitable.py $(B)/kexnt.def kexnt_targets.txt kexnt_cdecl.txt > $@

$(B)/kexnt_apitable.o: $(B)/kexnt_apitable.c
	$(CC) $(CFLAGS) -c $< -o $@

# No C runtime (see kexnt_crt.c): entry point is DllMain itself; libgcc only for 64-bit division helpers.
$(B)/kexnt.dll: $(KEXNT_OBJS) $(B)/kexnt_apitable.o $(B)/kexnt.def
	$(CC) $(LDFLAGS) -nostdlib -Wl,-e,_DllMain@12 -Wl,--image-base,0x6A000000 -o $@ $(KEXNT_OBJS) $(B)/kexnt_apitable.o \
	  $(B)/kexnt.def $(LIBS) $(LIBGCC) -Wl,--out-implib,$(B)/libkexnt.a
	@$(CROSS)nm $@ > $(B)/kexnt.nm && python3 check_pic.py $@ $(B)/kexnt.nm || { rm -f $@; exit 1; }
	@if $(OBJDUMP) -p $@ | grep "DLL Name:" | grep -viE "KERNEL32|ADVAPI32"; then \
	  echo "kexnt.dll must import only KERNEL32/ADVAPI32 (see kexnt_crt.c)"; rm -f $@; exit 1; fi
	@# Import library with stdcall-decorated names (Name@N -> export Name): GNU ld does not map __imp__Name@N to an
	@# undecorated import by itself (lld does), so the stub DLLs that import from kexnt link with both toolchains.
	@{ echo "LIBRARY kexnt.dll"; echo "EXPORTS"; awk -F= '/=/ { n = $$1; gsub(/[ \t]/, "", n); at = index($$2, "@"); \
	  print "    " n (at ? substr($$2, at) : "") }' $(B)/kexnt.def; } > $(B)/kexnt_imp.def
	$(DLLTOOL) -k -d $(B)/kexnt_imp.def -D kexnt.dll -l $(B)/libkexnt.a

# KEXVER.DLL: version profiles api library (one implementation per Windows version, picked by core.ini index).
$(B)/kexver.dll: kexver.c $(B)/kexnt_crt.o kexnt_common.h | $(B)
	$(CC) $(CFLAGS) $(LDFLAGS) -nostdlib -Wl,--kill-at -Wl,-e,_DllMain@12 -Wl,--image-base,0x69000000 -o $@ \
	  kexver.c $(B)/kexnt_crt.o -lkernel32 $(LIBGCC)
	@if $(OBJDUMP) -p $@ | grep "DLL Name:" | grep -viE "KERNEL32"; then \
	  echo "kexver.dll must import only KERNEL32"; rm -f $@; exit 1; fi

# Self-test: loads kexnt.dll dynamically and exercises the exports (runs on Win98 or Wine).
$(B)/kextest.exe: tests/kextest.c kexng_build.h $(CRT486_DEPS) | $(B)
	$(CC) -O1 $(CPUFLAGS) -D__USE_MINGW_ANSI_STDIO=0 -Wall -std=gnu99 -fno-stack-protector -fno-asynchronous-unwind-tables \
	  -Wl,--subsystem,console:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 -Wl,--large-address-aware $(CRT486_EXE) -o $@ $< -lole32 -luuid -lversion -lgdi32 -luser32 -ladvapi32 -lkernel32

EXE_FLAGS := -O1 $(CPUFLAGS) -D__USE_MINGW_ANSI_STDIO=0 -Wall -std=gnu99 -fno-stack-protector -fno-asynchronous-unwind-tables \
  -Wl,--subsystem,console:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 $(CRT486_EXE)

# SQLite the way Chromium uses it (mmap, exclusive locking, TRUNCATE journal, WAL), NT code path (build 24).
$(B)/sqlite3.o: third_party/sqlite/sqlite3.c | $(B)
	$(CC) -O2 $(CPUFLAGS) -D__USE_MINGW_ANSI_STDIO=0 -fno-stack-protector -fno-asynchronous-unwind-tables -DSQLITE_WIN32_GETVERSIONEX=0 \
	  -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DEFAULT_MEMSTATUS=0 -w -c $< -o $@
$(B)/sqltest.exe: tests/sqltest.c $(B)/sqlite3.o $(CRT486_DEPS) | $(B)
	$(CC) $(EXE_FLAGS) -Ithird_party/sqlite -o $@ $< $(B)/sqlite3.o -lkernel32

# Routing test: imports Vista+/Win10 names STATICALLY from KERNEL32/NTDLL/api-ms (needs KernelEx + kexnt).
$(B)/kexroute.exe: tests/kexroute.c $(CRT486_DEPS) | $(B)
	$(CC) $(EXE_FLAGS) -o $@ $< -lkernel32 -lntdll -lsynchronization

# Genuine Win10 ucrtbase.dll tests. ucrtload: built against msvcrt, loads ucrtbase.dll dynamically.
$(B)/ucrtload.exe: tests/ucrtload.c $(CRT486_DEPS) | $(B)
	$(CC) $(EXE_FLAGS) -o $@ $< -lkernel32

# ucrttest: linked like a VS2015+ program (imports api-ms-win-crt-*). Needs a UCRT MinGW toolchain:
#   make UCRT_CC=/path/to/llvm-mingw-ucrt/bin/i686-w64-mingw32-gcc
$(B)/ucrttest.exe: tests/ucrttest.c | $(B)
	$(UCRT_CC) $(filter-out $(CRT486_EXE),$(EXE_FLAGS)) -o $@ $< -lkernel32   # UCRT start-up: test of Win10 ucrtbase (SSE2 CPUs only)

# vertest: what version a program is told under its KernelEx profile; imports GetTickCount64 from an
# api set so our shells (and the NT PEB emulation) load.
$(B)/vertest.exe: tests/vertest.c $(CRT486_DEPS) | $(B)
	printf 'LIBRARY api-ms-win-core-sysinfo-l1-1-0.dll\nEXPORTS\n    GetTickCount64@0\n' > $(B)/vt_sysinfo.def
	$(DLLTOOL) -k -d $(B)/vt_sysinfo.def -l $(B)/libvt_sysinfo.a
	$(CC) $(EXE_FLAGS) -o $@ $< $(B)/libvt_sysinfo.a -lkernel32

# kexcfg: which core.ini configurations the running KernelEx core actually loaded (+ VEH state).
$(B)/kexcfg.exe: tests/kexcfg.c $(CRT486_DEPS) | $(B)
	$(CC) $(EXE_FLAGS) -o $@ $< -ladvapi32 -lkernel32

# Debugger / crash logger: KEXDBG program args -> KEXDBG.LOG (module map, exceptions, stack).
$(B)/kexdbg.exe: tests/kexdbg.c $(CRT486_DEPS) | $(B)
	$(CC) $(EXE_FLAGS) -o $@ $< -lkernel32

# Import checker: KEXIMP file.dll -> KEXIMP.LOG (which imports cannot be resolved under this KernelEx mode).
$(B)/kxlegacy.exe: tests/kxlegacy.c $(CRT486_DEPS) | $(B)
	$(CC) -O1 $(CPUFLAGS) -Wall -std=gnu99 -fno-stack-protector -fno-asynchronous-unwind-tables \
	  -Wl,--subsystem,console:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 $(CRT486_EXE) -o $@ $< -lkernel32

$(B)/keximp.exe: tests/keximp.c $(CRT486_DEPS) | $(B)
	$(CC) $(EXE_FLAGS) -o $@ $< -lkernel32

# Chrome test-mode launcher (CHRVAR1..4.BAT on the CD).
$(B)/chrvar.exe: tests/chrvar.c kexng_build.h $(CRT486_DEPS) | $(B)
	$(CC) $(EXE_FLAGS) -mwindows -o $@ $< -lkernel32 -luser32 -lgdi32 -ladvapi32 -lwsock32

# KernelEx tab (KernelEx 4.5.2's sheet.dll, ../sheet) built with MinGW; build 58 adds "Report real OS version to
# websites" for browsers. kvec instead of std::vector, own operator new/delete (sheet/ngrt.cpp), no C++ runtime.
SHEET_SRCS := ../sheet/sheet.cpp ../sheet/KexLinkage.cpp ../sheet/server.cpp ../sheet/factory.cpp ../sheet/ngrt.cpp
SHEET_CXXFLAGS := -O2 $(CPUFLAGS) -fno-exceptions -fno-rtti -fno-stack-protector -fno-asynchronous-unwind-tables \
	-fno-threadsafe-statics -I../sheet -idirafter ../common -D__USE_MINGW_ANSI_STDIO=0 -Dsnprintf=_snprintf -DWIN32 -D_WINDOWS -DNDEBUG -D_WIN32_IE=0x0500 -D_WIN32_WINNT=0x0400 -w
$(B)/sheet.dll: $(SHEET_SRCS) ../sheet/sheet.rc ../sheet/resource.h ../sheet/KexLinkage.h ../sheet/kexcore_min.h ../sheet/server.def | $(B)
	$(CROSS)windres -I../sheet -O coff ../sheet/sheet.rc -o $(B)/sheet_res.o
	$(CROSS)g++ $(SHEET_CXXFLAGS) -shared -s -o $@ $(SHEET_SRCS) $(B)/sheet_res.o ../sheet/server.def -static-libgcc -nostdlib++ -nostartfiles -Wl,-e,_DllEntry@12 \
	  -Wl,--subsystem,windows:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 -Wl,--disable-dynamicbase -Wl,--disable-nxcompat \
	  -Wl,--enable-reloc-section -lkernel32 -luser32 -lgdi32 -lcomctl32 -ladvapi32 -lshell32 -lshlwapi -lole32 -luuid -lmsvcrt

# build 131: KernelEx's psapi.dll (../auxiliary/psapi/psapi.c, unchanged) + psapi/psapi_ng.c (GetModuleInformation,
# GetMappedFileNameA/W, EnumProcessModulesEx, GetPerformanceInfo -> kexnt's K32 functions). KEXSETUP puts it into the
# KernelEx folder (KernelEx's own kept as PSAPI.ORG).
$(B)/psapi.dll: ../auxiliary/psapi/psapi.c psapi/psapi_ng.c psapi/psapi.def psapi/kernelex.def | $(B)
	$(CROSS)dlltool -d psapi/kernelex.def -l $(B)/libkernelex_psapi.a
	$(CC) -O2 $(CPUFLAGS) -fno-stack-protector -fno-asynchronous-unwind-tables -Ipsapi -DGetProcessId=_GetProcessId -w -shared -s -o $@ \
	  ../auxiliary/psapi/psapi.c psapi/psapi_ng.c psapi/psapi.def $(B)/libkernelex_psapi.a -nostartfiles -Wl,-e,_DllMain@12 \
	  -Wl,--subsystem,windows:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 -Wl,--disable-dynamicbase -Wl,--disable-nxcompat \
	  -Wl,--enable-reloc-section -Wl,--image-base,0x7D020000 -lkernel32

# build 140: KernelEx's uxtheme.dll (../auxiliary/uxtheme) built with GCC; its DllMain also loads in programs kexnt's gate
# calls modern (WPF's UxThemeWrapper failed with ERROR_DLL_INIT_FAILED in .NET programs)
$(B)/uxtheme.dll: ../auxiliary/uxtheme/uxtheme.c ../auxiliary/uxtheme/metric.c ../auxiliary/uxtheme/uxtheme.def | $(B)
	$(CC) -Os $(CPUFLAGS) -fno-stack-protector -fno-asynchronous-unwind-tables -w -shared -s -nostdlib -o $@ \
	  ../auxiliary/uxtheme/uxtheme.c ../auxiliary/uxtheme/metric.c ../auxiliary/uxtheme/uxtheme.def -lkernel32 -lgdi32 -luser32 \
	  -Wl,--enable-stdcall-fixup -Wl,-e,_DllMain@12 -Wl,--subsystem,windows:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 \
	  -Wl,--disable-dynamicbase -Wl,--disable-nxcompat -Wl,--enable-reloc-section

# build 144: KernelEx's wtsapi32.dll (../auxiliary/wtsapi32 + winsta, statically) built with GCC; its DllMain also loads in
# programs kexnt's gate calls modern (.NET 4 WPF: WTSRegisterSessionNotification failed with ERROR_DLL_INIT_FAILED)
$(B)/wtsapi32.dll: ../auxiliary/wtsapi32/wtsapi32.c ../auxiliary/winsta/winsta.c ../auxiliary/wtsapi32/wtsapi32.def ../auxiliary/gcc_compat.h $(CRT486_DEPS) | $(B)
	$(CC) -Os $(CPUFLAGS) -fno-stack-protector -fno-asynchronous-unwind-tables -w -include ../auxiliary/gcc_compat.h \
	  -DDllMain=winsta_DllMain -c -o $(B)/winsta_aux.o ../auxiliary/winsta/winsta.c
	$(CC) -Os $(CPUFLAGS) -fno-stack-protector -fno-asynchronous-unwind-tables -w -shared -s -include ../auxiliary/gcc_compat.h $(CRT486_DLL) -o $@ \
	  ../auxiliary/wtsapi32/wtsapi32.c $(B)/winsta_aux.o ../auxiliary/wtsapi32/wtsapi32.def -lkernel32 -luser32 \
	  -Wl,--enable-stdcall-fixup -Wl,-e,_DllMain@12 -Wl,--subsystem,windows:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 \
	  -Wl,--disable-dynamicbase -Wl,--disable-nxcompat -Wl,--enable-reloc-section

# build 152: data-only PIDGEN.DLL and HAL.DLL for the Windows XP hotfix engine (ntdata/dataonly.c)
$(B)/pidgen.dll $(B)/hal.dll: $(B)/%.dll: ntdata/dataonly.c ntdata/%.rc | $(B)
	$(CROSS)windres -O coff ntdata/$*.rc -o $(B)/$*_res.o
	$(CC) -O2 $(CPUFLAGS) -fno-stack-protector -fno-asynchronous-unwind-tables -nostdlib -shared -s -o $@ ntdata/dataonly.c $(B)/$*_res.o \
	  -Wl,-e,_DllMain@12 -Wl,--subsystem,windows:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 \
	  -Wl,--disable-dynamicbase -Wl,--disable-nxcompat -Wl,--enable-reloc-section

# build 131: KernelEx's userenv.dll (../auxiliary/userenv/userenv.c, unchanged) + userenv/userenv_ng.c
# (EnterCriticalPolicySection / LeaveCriticalPolicySection). KEXSETUP: KernelEx folder, original kept as USERENV.ORG.
$(B)/userenv.dll: ../auxiliary/userenv/userenv.c userenv/userenv_ng.c userenv/userenv.def $(CRT486_DEPS) | $(B)
	$(CC) -O2 $(CPUFLAGS) -fno-stack-protector -fno-asynchronous-unwind-tables -Iuserenv -include userenv/compat.h -w -shared -s -o $@ \
	  ../auxiliary/userenv/userenv.c userenv/userenv_ng.c userenv/userenv.def -Wl,--subsystem,windows:4.0 -Wl,--major-os-version,4 \
	  -Wl,--minor-os-version,0 -Wl,--disable-dynamicbase -Wl,--disable-nxcompat -Wl,--enable-reloc-section -Wl,--image-base,0x7D0A0000 $(CRT486_DLL) \
	  -lkernel32 -lshell32 -lshlwapi -luser32 -ladvapi32 -lole32 -luuid

# Windows 98 USER/GDI thunk return checker (VMware vs 86Box), build 55e.
$(B)/thunktst.exe: tests/thunktst.c $(CRT486_DEPS) | $(B)
	$(CC) $(EXE_FLAGS) -o $@ $< -lkernel32 -luser32 -lgdi32

# Thread dump on request: KEXDUMP -> KEXHANG_<program>.LOG (hang_ext.c).
$(B)/kexdump.exe: tests/kexdump.c $(CRT486_DEPS) | $(B)
	$(CC) $(EXE_FLAGS) -o $@ $< -lkernel32

# Test DLL with a static TLS directory (kextest [TLS DLL]).
$(B)/kextls.dll: tests/kextls.c $(CRT486_DEPS) | $(B)
	$(CC) -O2 $(CPUFLAGS) -shared -Wl,--subsystem,windows:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 -Wl,--image-base,0x63000000 $(CRT486_DLL) -o $@ $<
# Same image base, no TLS: loaded and freed first so kextls.dll reuses its address (build 45).
$(B)/kexnotls.dll: tests/kexnotls.c $(CRT486_DEPS) | $(B)
	$(CC) -O2 $(CPUFLAGS) -shared -Wl,--subsystem,windows:4.0 -Wl,--major-os-version,4 -Wl,--minor-os-version,0 -Wl,--image-base,0x63000000 $(CRT486_DLL) -o $@ $<

# KEXAUDIO.DLL: Core Audio (MMDevice API / WASAPI shared mode) over waveOut, registered as CLSID_MMDeviceEnumerator (build 39).
$(B)/kexaudio.dll: audio/kexaudio.c audio/kexaudio.def $(CRT486_DEPS) | $(B)
	$(CC) $(CFLAGS) $(LDFLAGS) -Wl,--image-base,0x6C000000 $(CRT486_DLL) -o $@ audio/kexaudio.c audio/kexaudio.def -lwinmm -lole32 -luser32 $(LIBS)

# Installs kexnt.dll into an existing KernelEx (core.ini contents=, KnownDLLs, api-ms DLLs).
$(B)/kexsetup.exe: tests/kexsetup.c tests/msroot2001.h tests/msroot2010.h tests/msroot2011.h tests/verisigng5.h kexng_build.h $(CRT486_DEPS) | $(B)
	$(CC) $(EXE_FLAGS) -o $@ $< -ladvapi32 -lkernel32

# Every import of every built binary must exist in the Win98 SE DLLs (or our own DLLs).
verify: all
	python3 ../tools/re_scripts/verify_win98_imports.py --win98 $(WIN98_DLLS) --ours $(B) --kex ../docs/kex_inventory.json $(B)/*.dll $(B)/kextest.exe $(B)/kexsetup.exe
	python3 tests/check_apitable.py $(B)/kexnt.dll

# One .def per API set, generated from apisets.txt (forwarders only + KexApiSetInfo).
# .def/.fwd/.thunks.c per API set (gen_apiset_thunks.py): system-DLL targets become lazy thunks
# (PE forwarders to them bypass KernelEx - see the script), kexnt/ucrtbase targets stay forwarders.
# lld (clang) wrongly decorates forwarder targets in i386 .def files ("_kexnt.Name"), so with
# clang the forwarders go to the linker as -export: options (response file $*.fwd) instead.
$(B)/%.def: $(APISET_TABLES) gen_apiset_thunks.py | $(B)
	python3 gen_apiset_thunks.py $* $(B) "$(IS_CLANG)" $(APISET_TABLES)

# Own image base per small DLL (dll_base.py): not the linker default 0x10000000, which big DLLs want.
SMALL_DLL_NAMES = $(APISETS) $(shell awk '!/^\#/ && NF==3 {print $$1}' stubs/stubs.txt | sort -u | sed 's/\.[^.]*$$//')

$(B)/%.dll: api_sets_shim.c $(B)/%.def kexnt_common.h gen_apiset_deps.sh dll_base.py
	deps=$$(sh gen_apiset_deps.sh $* $(B) $(DLLTOOL)); \
	$(CC) $(CFLAGS) -I. -DAPISET_NAME='"$*"' $(LDFLAGS) -nostartfiles -Wl,-e,_DllMain@12 -Wl,--image-base,$$(python3 dll_base.py $* $(SMALL_DLL_NAMES)) -o $@ api_sets_shim.c $(B)/$*.deps.c $(B)/$*.thunks.c $(B)/$*.def \
	  $(if $(filter 1,$(IS_CLANG)),@$(B)/$*.fwd) $$deps $(LIBS)

# Stub DLLs for Windows DLLs absent on Win98 SE (stubs/stubs.txt -> stubs/gen_stubs.py). Stack sizes are
# taken from the MinGW import libraries of the toolchain, which must be the clang/llvm-mingw one.
MINGW_LIBDIR ?= $(dir $(shell command -v $(CC)))../i686-w64-mingw32/lib
SB := $(B)/stubs
$(SB)/decor.txt: | $(B)
	mkdir -p $(SB)
	for f in $(MINGW_LIBDIR)/lib*.a; do $(NM) "$$f" 2>/dev/null | awk '$$2=="T" && $$3 ~ /^_[A-Za-z].*@[0-9]+$$/ {print substr($$3,2)}'; done | sort -u > $@

$(SB)/stub_dlls.txt: stubs/stubs.txt stubs/gen_stubs.py $(SB)/decor.txt
	python3 stubs/gen_stubs.py stubs/stubs.txt $(SB)/decor.txt $(SB)

STUB_BASES := $(shell awk '!/^\#/ && NF==3 {print $$1}' stubs/stubs.txt | sort -u)
STUB_DLLS := $(addprefix $(SB)/,$(STUB_BASES))

$(SB)/%: $(SB)/stub_dlls.txt stubs/stub_main.c $(wildcard stubs/*.rc) $(B)/kexnt.dll $(B)/kexnt_crt.o dll_base.py
	b=$$(basename $* | sed 's/\.[^.]*$$//' | tr A-Z a-z); res=; \
	if [ -f stubs/$$b.rc ]; then $(CROSS)windres -O coff stubs/$$b.rc -o $(SB)/$$b.res.o && res=$(SB)/$$b.res.o; fi; \
	$(CC) $(CFLAGS) -Wno-unused-parameter -Wno-missing-declarations $(LDFLAGS) -nostdlib -Wl,-e,_DllMain@12 \
	  -Wl,--image-base,$$(python3 dll_base.py $$b $(SMALL_DLL_NAMES)) -o $@ \
	  stubs/stub_main.c $(SB)/$$b.gen.c $$( [ -f stubs/$$b.c ] && echo stubs/$$b.c ) $(SB)/$$b.def $(B)/kexnt_crt.o $$res \
	  $(B)/libkexnt.a -lkernel32 -ladvapi32 -lole32 -lgdi32 -luser32 $(LIBGCC)

stubs: $(STUB_DLLS)
.PHONY: stubs

# D3DCompiler_47.dll with a real HLSL compiler: vkd3d-shader/vkd3d-utils (LGPL, third_party/vkd3d, see its
# README.KernelEx-NG.txt). Not part of 'all' or the CD yet: the stub (stubs.txt) stays until this one is tested on 98.
VK      := third_party/vkd3d
VKB     := $(B)/vkd3d
VK_SRCS := $(wildcard $(VK)/libs/vkd3d-common/*.c $(VK)/libs/vkd3d-shader/*.c $(VK)/libs/vkd3d-utils/*.c) \
           $(VK)/kx/generated/hlsl.tab.c $(VK)/kx/generated/hlsl.yy.c $(VK)/kx/generated/preproc.tab.c $(VK)/kx/generated/preproc.yy.c
VK_OBJS := $(addprefix $(VKB)/,$(notdir $(VK_SRCS:.c=.o)))
VK_CFLAGS := -O2 $(CPUFLAGS) -D__USE_MINGW_ANSI_STDIO=0 -std=gnu11 -w -DWINE_NO_NAMELESS_EXTENSION \
           -DLIBVKD3D_SHADER_SOURCE -DLIBVKD3D_UTILS_SOURCE -I$(VK)/kx -I$(VK)/kx/generated -I$(VK)/include \
           -I$(VK)/include/private -I$(VK)/libs/vkd3d-shader -ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables
vpath %.c $(VK)/libs/vkd3d-common $(VK)/libs/vkd3d-shader $(VK)/libs/vkd3d-utils $(VK)/kx/generated
$(VKB):
	mkdir -p $@
$(VKB)/reflection.o: VK_EXTRA := -include $(VK)/kx/kx_compat.h
$(VKB)/hlsl.yy.o: VK_EXTRA := -DNONAMELESSUNION
$(VKB)/debug.o: VK_EXTRA := -DInitOnceExecuteOnce=kx_InitOnceExecuteOnce
$(VKB)/%.o: %.c | $(VKB)
	$(CC) $(VK_CFLAGS) $(VK_EXTRA) -c $< -o $@
$(VKB)/d3dcompiler_47.dll: $(VK_OBJS) $(VK)/d3dcompiler_47/d3dcompiler_47.c $(VK)/d3dcompiler_47/d3dcompiler_47.def $(VK)/d3dcompiler_47/d3dcompiler_47.rc
	$(CROSS)windres -O coff $(VK)/d3dcompiler_47/d3dcompiler_47.rc -o $(VKB)/d3dcompiler_47.res.o
	$(CC) -O2 $(CPUFLAGS) -Wall -D_WIN32_WINNT=0x0600 -c $(VK)/d3dcompiler_47/d3dcompiler_47.c -o $(VKB)/d3dcompiler_47_glue.o
	$(CC) $(LDFLAGS) -Wl,--gc-sections -Wl,--image-base,0x6E000000 -o $@ $(VKB)/d3dcompiler_47_glue.o $(VK_OBJS) \
	  $(VKB)/d3dcompiler_47.res.o $(VK)/d3dcompiler_47/d3dcompiler_47.def -luuid
	python3 check_cpu486.py $(OBJDUMP) $@
d3dcompiler: $(VKB)/d3dcompiler_47.dll
.PHONY: d3dcompiler

# Build 153: everything that goes on the CD, checked for 486-safe code (check_cpu486.py). ucrttest.exe is left out: it
# tests Windows 10's ucrtbase.dll, which needs an SSE2 CPU itself.
CHECK486_FILES = $(filter-out $(B)/ucrttest.exe,$(wildcard $(B)/*.dll $(B)/*.exe)) $(STUB_DLLS) vxd_alias/kexalias.vxd
check486: all stubs
	@python3 check_cpu486.py $(OBJDUMP) $(CHECK486_FILES)
.PHONY: check486

check: all
	@for f in $(B)/*.dll; do echo "== $$f"; $(OBJDUMP) -p $$f | sed -n '/\[Ordinal\/Name Pointer\] Table/,/^$$/p'; done

# ISO for attaching to the Win98 VM as a CD (VMware or QEMU). xorriso if present, else tools/mkiso.py.
iso: all stubs
	python3 check_cpu486.py $(OBJDUMP) $(CHECK486_FILES)   # must run on every Windows 98 CPU: 486 and later (build 153)
	# build 150: one folder per kind of file; KEXSETUP.EXE and README.TXT stay in the root
	rm -rf $(B)/iso && mkdir -p $(B)/iso/SYSTEM $(B)/iso/APISETS $(B)/iso/STUBS $(B)/iso/TOOLS $(B)/iso/TESTS
	cp $(B)/kexsetup.exe $(B)/iso/KEXSETUP.EXE
	cp $(B)/kexnt.dll $(B)/kexver.dll $(B)/kexaudio.dll $(B)/sheet.dll $(B)/psapi.dll $(B)/uxtheme.dll $(B)/wtsapi32.dll $(B)/userenv.dll $(B)/pidgen.dll $(B)/hal.dll $(B)/iso/SYSTEM/
	cp vxd_alias/kexalias.vxd $(B)/iso/SYSTEM/KEXALIAS.VXD
	python3 -I gen_l_intl.py $(B)/iso/SYSTEM/L_INTL.NLS   # NT casing table from Unicode data (.NET 2.0-3.5 runtime)
	cp $(APISET_DLLS) $(B)/iso/APISETS/
	cp $(STUB_DLLS) $(SB)/stub_dlls.txt $(B)/iso/STUBS/
	cp $(B)/kexcfg.exe $(B)/kexdbg.exe $(B)/kexdump.exe $(B)/keximp.exe $(B)/kexroute.exe $(B)/chrvar.exe $(B)/iso/TOOLS/
	cp tests/TRACEON.REG tests/TRACEOFF.REG tests/PROFON.REG tests/PROFOFF.REG tests/BOOSTON.REG tests/BOOSTOFF.REG tests/CHRBLOFF.REG tests/GLKEEPOFF.REG tests/GLKEEPON.REG tests/GATEOFF.REG tests/GATEON.REG $(B)/iso/TOOLS/
	for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do printf '@echo off\r\nC:\\KEXTEST\\TOOLS\\CHRVAR.EXE %s\r\n' $$n > $(B)/iso/TOOLS/CHRVAR$$n.BAT; done
	printf '@echo off\r\nC:\\KEXTEST\\TOOLS\\KEXDBG.EXE -attach EXPLORER.EXE -log C:\\EXPLDBG.LOG\r\n' > $(B)/iso/TOOLS/EXPLDBG.BAT
	cp tests/chrome159_shm.bp $(B)/iso/TOOLS/KEXDBG.BP
	sed 's/$$/\r/' tests/MYPAL_USER.JS > $(B)/iso/TOOLS/USER.JS
	# kextest finds kexnt.dll (and kexnt its KEXALIAS.VXD), kexver.dll, kextls/kexnotls.dll, KXLEGACY.EXE and stub_dlls.txt next to itself
	cp $(B)/kextest.exe $(B)/vertest.exe $(B)/thunktst.exe $(B)/sqltest.exe $(B)/ucrtload.exe $(B)/kxlegacy.exe $(B)/kextls.dll $(B)/kexnotls.dll $(B)/kexnt.dll $(B)/kexver.dll $(SB)/stub_dlls.txt $(B)/iso/TESTS/
	cp vxd_alias/kexalias.vxd $(B)/iso/TESTS/KEXALIAS.VXD
	[ ! -f $(B)/ucrttest.exe ] || cp $(B)/ucrttest.exe $(B)/iso/TESTS/
	printf '@echo off\r\nkextest stress\r\n' > $(B)/iso/TESTS/STRESS.BAT
	[ -z "$(WIN10_DLLS)" ] || { mkdir -p $(B)/iso/WIN10 && for f in DWrite TextShaping ucrtbase; do [ ! -f $(WIN10_DLLS)/$$f.dll ] || cp $(WIN10_DLLS)/$$f.dll $(B)/iso/WIN10/; done; cp $(WIN10_DLLS)/ucrtbase.dll $(B)/iso/TESTS/; }   # Windows 10 DLLs supplied by the builder (KEXSETUP installs them) - private test CD only
	sed 's/$$/\r/' README_ISO.TXT > $(B)/iso/README.TXT
	[ -z "$(ISO_NOTES)" ] || sed 's/$$/\r/' $(ISO_NOTES) >> $(B)/iso/README.TXT   # optional extra test notes for a test CD
	if command -v xorriso >/dev/null; then xorriso -as mkisofs -J -r -V KEXNG -o $(B)/kexng.iso $(B)/iso; \
	elif command -v genisoimage >/dev/null; then genisoimage -quiet -J -r -V KEXNG -o $(B)/kexng.iso $(B)/iso; \
	else python3 ../tools/mkiso.py -V KEXNG -o $(B)/kexng.iso $(B)/iso; fi

clean:
	rm -rf $(B)

.PHONY: all check iso clean verify
.SECONDARY:

# Regenerate apisets.txt from the Win10 api-set forwarders (needs win10/win98 dumps from tools/re_scripts).
RE_OUT ?= $(HOME)/re_out
apisets: $(B)/kexnt.def
	python3 ../tools/re_scripts/gen_apisets.py --win10 $(RE_OUT)/win10_dump.json --win98 $(RE_OUT)/win98cd_dump.json \
	  --kex ../docs/kex_inventory.json --kexnt-def $(B)/kexnt.def --manual apisets_manual.txt \
	  -o apisets.txt --report ../docs/apisets_report.md
.PHONY: apisets

# KEXALIAS.VXD (helper VxD, ring 0) - needs Open Watcom (WATCOM=...); the built kexalias.vxd is kept in vxd_alias/
vxd:
	cd vxd_alias && PATH=$(WATCOM)/binl64:$$PATH INCLUDE=$(WATCOM)/h:$(WATCOM)/h/nt WATCOM=$(WATCOM) \
	  wcc386 -q -wx -s -zls -mf -DVXD32 -fpi87 -ei -oeatxhn -wcd=303 -5s -fp5 -fo=kexalias.obj kexalias.c && \
	  PATH=$(WATCOM)/binl64:$$PATH WATCOM=$(WATCOM) wlink op quiet @kexalias.lnk && \
	  (test -x fixlink.bin || gcc -O2 fixlink.c -o fixlink.bin) && ./fixlink.bin -vxd32 kexalias.vxd
.PHONY: vxd
