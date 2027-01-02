
## Build 72: CHRVAR8 process count
CHRVAR8 also passes --process-per-site --disable-site-isolation-trials and disables SitePerProcess, SpareRenderer,
Prerender2, NoStatePrefetch, SpeculativeServiceWorkerWarmUp: every chrome.dll child costs ~41 MB of private
big-section copies on Windows 98, so the number of processes decides whether 1 GB is enough.

## Build 73: CHRVAR housekeeping
CHRVAR ends leftover CHROME.EXE processes before starting Chrome; CHRVAR8 enables NetworkServiceInProcess2.

## Build 74: Save dialog name
filedlg_ext.c installs an OFN hook that sets the suggested file name into the dialog's edt1 at CDN_INITDONE.

## Build 75: Save dialog name refill and foreground; no tab discarding
fd_hook refills an empty name box on CDN_FOLDERCHANGE/TYPECHANGE and timers, and brings the dialog to the
foreground via AttachThreadInput. CHRVAR sets the TabDiscardingExceptions policy to "*".

## Build 76
SHOpenFolderAndSelectItems via explorer /select; Chromium-style helper processes (--type=) end when their parent
process has ended (hang_ext.c orphan watcher).

## Build 77
chrome.dll .rdata is shared between processes again (veh_ext.c): import-table patches into it are undone when the
program restores the protection (rdata_patch), so the other processes keep the real functions; KEXNG_PRIVRDATA=1
restores the per-process copies. The browser brings a helper process's file dialog to the front (hang_ext.c).
Pipe ends count as gone only when OpenEvent says the name does not exist (pipe_ext.c).

## Build 78
kex_bigsec_protect reports the section's protection as the old value, so a program's restore call is recognised
and the shared-.rdata import-table patch is undone (build 77 left it in place: every helper crashed at address 0).


## Build 79
K32QueryWorkingSetEx answers for the own process (committed = valid); CertControlStore AUTO_RESYNC/CANCEL_NOTIFY
succeed; KEXCRASH exit lines carry wall-clock time and process id.

## Build 80
The crash log of an unhandled exception ends with the process's last 4 pipe writes as text (pipe_ext.c ring):
what a Chromium child sent last before a CHECK on a refused request.

## Build 81
Pipe-end liveness takes a second opinion from the end's K32 event object before declaring the other end gone;
GetDpiForMonitor's DPI is read once; helper processes ask the browser (named event + mapping) to bring their
file dialog to the front.

## Build 82
The pipe-end second opinion applies only to ends made by another process. Closing or handing a pipe end to
another process is written to KEXCRASH (who closes the tab channels).

## Build 83
CreateProcess honours PROC_THREAD_ATTRIBUTE_HANDLE_LIST: Windows 98 hands a child every inheritable handle, so
before build 83 each new renderer/utility got copies of other tabs' pipe ends and, when it exited or closed
them, the browser saw those tabs' connections drop. procspawn_ext.c now clears the inherit flag of every
handle not in the list for the duration of the CreateProcess call (one launch at a time) and restores it.
A failed client-end creation in pipe_ext.c open_client is written to KEXCRASH (error, slots in use).

## Build 84
kextest's child-process test now lists every handle the child needs (as Chromium does) and checks that an
inheritable handle left out of the list does not reach the child and keeps its inherit flag in the parent.
No change to kexnt from build 83.

## Build 85
- Positional file I/O is atomic: Windows 98 has no OVERLAPPED offsets on disk files, so kexnt seeks and then
  reads/writes (kex_ReadFile/kex_WriteFile, NtReadFile/NtWriteFile, SetFileInformationByHandle end-of-file).
  The pair now runs under a lock chosen by the handle (pipe_ext.c kex_fpos_lock, 32 locks); before, a second
  thread could move the file pointer in between and the read returned bytes from the wrong place.
- res_ext.c: resources of data-file modules (LoadLibraryEx AS_DATAFILE, handle = base | 1) are read from the
  PE file by kexnt: EnumResourceNamesW/A, FindResource(Ex)W/A, LoadResource, SizeofResource, LockResource, and
  LoadImageW/A for icons/cursors (gdiguard_ext.c). Raw-file and image layouts are both recognised.
- memstat_ext.c: a KEXCRASH note when the swap file is nearly full (with free disk space).

## Build 86
shm_ext.c: a read-only, unnamed CreateFileMapping of a file of 1 MB or more that this process opened read-only
gets a name made from the file's path, size and last-write time (KexNG_RO_<hash>_<size>_<time>). Windows 98 makes
a new mapping - a new copy in the 1 GB shared arena - for every unnamed mapping of a file; with the name every
process shares one mapping object. The caller never sees ERROR_ALREADY_EXISTS. If the named call fails, the
unnamed call is made as before.

## Build 87
- shm_ext.c: shared read-only file mappings only for files inside the program's folder.
- Notes: pipe-end close notes carry the closing process id, pipe-end duplications the target process id;
  crash dumps list heap text the stack points to (UTF-16 12+ chars, ASCII 20+).

## Build 88
Build 87's added Chromium switches are removed again: kexnt never changes a program's command line (the only
exception stays the opt-in "Report real OS version to websites" --user-agent of the KernelEx tab).

## Build 89 - kexnt only for programs built for newer Windows (gate_ext.c)
Every function kexnt publishes through the KernelEx resolver is a gate thunk generated by gen_apitable.py:
`cmp [kex_gate_state],2 / je <kexnt function> / push index / jmp kexgate_slow`. The state is decided once per
process (kexnt DllMain): MODERN if the EXE's MajorSubsystemVersion >= 5, or the user gave the program an NT
profile on the KernelEx tab (AppSettings\Configs entry other than DCFG1/WIN95/WIN98/WINME/NOHEAP, wildcards as
KernelEx), or the EXE exports KexNG_ModernProcess (kextest), or HKLM\Software\KernelEx\KexNG Gate=0. Otherwise
(Windows 98 programs, subsystem 4.x) every gate forwards to kex_prev_impl (kexbasen, kexbases, the system DLL) =
exactly what KernelEx gave before kexnt existed, cached per gate; a function that exists only in kexnt still runs
kexnt's (kexnt initialises itself on that first call). In such a process DllMain does nothing (no TLS slots, no
KERNEL32 hook registration, no logs, no profiler). tests/check_apitable.py follows the gates; KXLEGACY.EXE
(subsystem 4.0) reports its gate state to kextest. MS-DOS and 16-bit programs never reach KernelEx.

## Build 90
gate_ext.c: kexgate_slow keeps EAX/ECX/EDX/flags (calls that arrive before DllMain decided, MSVCRT helpers with
register arguments); decide() looks at the EXE header first (subsystem 5+ -> modern without any registry call).
GATEOFF.REG / GATEON.REG switch the gate off/on for Windows 9x programs (A/B test). hang_ext.c: a helper
process's dialog brought to the front is logged with its process id, title and texts.

## Build 91
sec_ext.c: when a process closes a SERVER pipe end, the EBP chain of the caller (28 frames, 12 per process) goes
to KEXCRASH (crashlog_ext.c kex_crashlog_callers) - which Chromium component closes a tab's link and why.

## Build 92
pipe_ext.c kex_zero_gap / kex_zero_to_pos: NT semantics for growing files - the part between the old end and a
write past it, a SetEndOfFile/SetFileInformationByHandle(EndOfFile) further out, or a writable file mapping larger
than the file is filled with zeros (Windows 98 leaves old disk contents). Runs under the positional-I/O lock, disk
files only. Chromium's disk cache and metrics files depend on it.

## Build 93
iocp_ext.c lock order: the completion-port lock (a spin lock) is the innermost lock. Pipe completions (arena mutex
held) and folder-handle completions queue packets under it, so nothing may take the pipe arena mutex, the folder
lock or the handle-facts lookups while holding it. CreateIoCompletionPort checks the handle before locking.

## Build 94
shm_ext.c kex_DuplicateHandle: a source or target process that has ended (signalled, or its PDB's environment
database pointer already 0) is refused with ERROR_ACCESS_DENIED as on NT - Windows 98's KERNEL32 would crash the
caller dereferencing the freed environment database (chrome_ext.c kex_process_alive).

## Build 95
tests/kextest.c test_pipe_stream: integrity stress test of kexnt pipes in byte mode with overlapped I/O both ways.

## Build 96
job_ext.c: job objects for modern programs with NT's kill-on-job-close (CloseHandle of the last job handle, owner
exit, owner killed from outside via a member-side watcher thread and the shared KXJOB_TABLE). tests/chrvar.c mode 9
(V8 single-threaded A/B test).

## Build 97
tests/chrvar.c modes 10-12 (V8 helper-thread A/B split).

## Build 98
tests/kextest.c test_simd_state: are SSE (XMM0-7, MXCSR) and x87 registers kept across Windows 98 thread switches,
Sleep, and SuspendThread+GetThreadContext (CONTEXT_CONTROL / CONTEXT_FULL, as prof_ext.c and hang_ext.c do).
tests/chrvar.c modes 13 (no streaming + single-threaded GC) and 14 (no streaming + background compiling off).

## Build 99
pipe_ext.c: positional-I/O lock keyed by the Windows 98 file object (duplicated handles share it), remembered per
thread; sequential disk ReadFile/WriteFile under it; fpos_check logs a file pointer moved during an emulated
positional read/write. shm_ext.c: notes disk files duplicated into another process. tests/chrvar.c: CHRVAR8 writes
Chrome's net log and checks every script body afterwards (C:\NETCHECK.TXT, C:\KEXBAD\).

## Build 100
tests/chrvar.c: CHRVAR8 runs a small DevTools-protocol client (127.0.0.1:9222) that saves the text V8 failed to
parse and compares it with Chrome's net-log copy of the same script (NETCHECK.TXT). kextest reports the first wrong
positional read in detail.

## Build 101
vxd_alias/kexalias.c version 4: before removing an alias, pages written through it are re-dirtied through the
section's own address (PTE dirty bit lives per mapping; a clean source PTE let Win98 drop the data -> zeros in the
other process). shm_ext.c kex_alias_release logs the counts (user-mode fallback for an older VxD).
tests/kextest.c test_alias_dirty (write through the alias only + memory pressure).

## Build 102
pipe_ext.c: one seek+I/O lock for all disk files (duplicated handles can be different K32 objects on the same file).
kextest: the memory-pressure part of test_alias_dirty only in stress mode.

## Build 103
tests/chrvar.c: CHRVAR8's DevTools client records each page's console, exceptions and log entries
(C:\KEXBAD\PAGE.TXT) and every 15 s the page state plus a screenshot (C:\KEXBAD\SHOTnn.JPG).

## Build 104
prof_ext.c: profiler self-cost, Windows 98 memory-manager counters over the run (PerfStats VMM/VCACHE), per-process
memory map (private/module/reserved/free, largest allocations, shared arena) in KEXPROF_*.LOG.

## Build 105
prof_ext.c: 25 ms sampling, PerfStats cpg values are bytes. vxd_alias/kexalias.c v5: IOCTL 4 = read page-table entries.
tests/kextest.c mem_where(): memory-manager counters + shared-arena blocks classified RAM/device/not present.
tests/chrvar.c: CDP target discovery events, wasDiscarded, discard/process-host vmodule logging.

## Build 106
vxd_alias/kexalias.c v6: IOCTL 5 VxD list, IOCTL 6 pointer search. tests/kextest.c who_owns(): owner inventory of big
shared-arena RAM blocks.

## Build 107
tests/kextest.c who_owns(): exact-value pointer search for big shared-arena blocks.

## Build 108
gdiguard_ext.c: guard_call restores FS:[0]; dead-window GetDC/GetWindowDC/GetDCEx answered NULL. tests/chrvar.c: UI DevTools
views-tree dump (C:\KEXBAD\UITREE.TXT).
## Build 109
gdiguard_ext.c: per-thread WH_CALLWNDPROC focus/activation history ring, printed by crashlog_ext.c under access
violations. tests/chrvar.c: UI DevTools dump replaced by a DevTools probe of chrome://webui-toolbar.top-chrome/
(browser_ui target) -> C:\KEXBAD\TOOLBAR.TXT; browser_ui targets' console/errors -> PAGE.TXT.
## Build 110
prof_ext.c mem_report: 16 largest address-space holders + reserved-size histogram. tests/chrvar.c: on-screen capture of
Chrome's window top strip at each toolbar probe (WINTOPn.BMP, links gdi32); screenshots of the newest page only.
## Build 111
dll_base.py: small DLLs (api-ms-win-*, ext-ms-win-*, stubs) at 0x6C400000 + 128 KB x index (was 0x5A000000 + 256 KB):
keeps 0x214B0000-0x69000000 free in Chrome processes so 1 GB contiguous reservations fit.
## Build 112
gdiguard_ext.c: WS_EX_NOACTIVATE emulation - windows created with the bit are remembered; per-thread WH_CBT hook
refuses mouse activation (HCBT_ACTIVATE with fMouse) for them, as NT does.
## Build 113
gdiguard_ext.c: per-thread HHOOKs kept and passed to CallNextHookEx. tests/chrvar.c: click probe (KEXCLICK lines).
## Build 114
gdiguard_ext.c: dispatched left clicks as KEXCRASH notes. tests/chrvar.c: click probe re-installed every 15 s.
## Build 115
gdiguard_ext.c: SetCapture/ReleaseCapture and GetMessageExtraInfo (touch signature) notes; sent button messages
in the WH_CALLWNDPROC hook. tests/chrvar.c: page input counters, hasFocus, activeElement in STATE.
## Build 116
tests/chrvar.c: DevTools mouse move per page every 15 s with acknowledgement timing; rAF / event-delay counters.
tests/kextest.c: page file totals and SYSTEM.INI paging settings.
## Build 117
yield_ext.c: timeGetTime TSC cache resyncs after 10 ms. mem_ext.c: failed VirtualAlloc names its caller.
tests/chrvar.c: rafat/now in the page counters.
## Build 118
tests/chrvar.c: CHRVAR8 without --renderer-process-limit=1.
## Build 119
shm_ext.c: failed CreateFileMapping / MapViewOfFile go to KEXCRASH with size, error and caller.
## Build 120
tests/kextest.c: VEH fault on a reserved page (not address 0); TLS test without the 10 s limit. QEMU
test VM scripts (not published).
## Build 121
pipe_ext.c: a pipe end whose name is gone is gone (no "event object still live" second opinion - that object was
another event Windows had put at the freed address). New ends clear their address from other slots (drop_aliases);
kex_CloseHandle tells pipe_ext when an end's last handle closed (kex_pipe_close_begin/_end) so the slot forgets the
address. mem_ext.c: live reservations >= 1 MB by caller, reported at the first real shortage. crashlog_ext.c:
TerminateProcess of another process noted. sysdll_ext.c: CertControlStore calls noted. shm_ext.c: read-only shared
mapping names its file; MapViewOfFile failure callers.
## Build 122
mem_ext.c kex_discard_private: MEM_RESET / DiscardVirtualMemory on private memory = decommit + recommit (pages
given back instead of swapped); MEM_RESET_UNDO on private memory fails. tests/kextest.c: [discarded memory].
## Build 123
laa_ext.c: large-address-aware NT 6+ programs get reservations above 2 GB (Windows 98 shared arena) when their own
2 GB are full - system-wide table KXLAA_TABLE/KXLAA_LOCK, owner-only release, sweeps free blocks of ended processes
(Windows 98 does not), 128 MB of the shared arena always kept free, <= 32 MB per block. mem_ext.c lets programs use
their own blocks up there. kextest.exe large address aware; [above 2 GB]. probes/lprobe.c.
## Build 124
installer_ext.c: NtShutdownSystem, GetSystemWow64Directory, GetNumaHighestNodeNumber, ETW session functions,
GetComputerObjectName, QueryDosDeviceA/W (NT device names), MSI 3 ordinals on MSI 2.0 (237-240, 242, 244, 246,
254, 270, 281), WLDAP32 ber_free (#301), GetPrivateProfileStringW with NT default handling (NSIS 3 hang).
gate_ext.c: g_always - kexnt functions every program gets (GetPrivateProfileStringW). stubs: xinput9_1_0.dll,
4 more winhttp. kexsetup: WINXP default rules for VC++ redistributable setups. kextest [installers].
Test VM: in-guest command agent + host server (not published);
probes DBG, ATTACH, SAMPLE, DUMPMEM, GPA, QDD, INI.
## Build 125
msicompat_ext.c: Windows Installer 3+ packages on Windows Installer 2.0 - the program's MSI.DLL calls (install, patch,
open, summary, verify; PATCH= lists) are served from a converted copy (CFB v4 -> v3 through Windows 98's OLE32,
summary minimum installer lowered, LaunchCondition VersionNT/ServicePackLevel as on XP SP2); WinVerifyTrust verifies a
version-4 MSI through an exact version-3 copy. fmtmsg_ext.c: FormatMessageW inserts (%1!I64u! etc.).
loader_ext.c: resource-only DLLs without relocations whose base is taken. pipe_ext.c: CreateFile strips \\?\ (VLC).
sec_ext.c: SetEntriesInAcl, SetNamedSecurityInfo. stubfix_ext.c: CryptAcquireContextA/W without CRYPT_SILENT.
installer_ext.c: MsiSetExternalUIRecord bridge, MsiSourceListAddSourceEx, more MSI 3 names. stubs/gdiplus.c (PNG/BMP).
kexsetup: "Microsoft Root Certificate Authority" (2001) into the local machine trusted roots (removed by /u).
vmtest.sh: boot 1 KEXSETUP, boot 2 kextest. Probes MSIT, WVT, CACQ, MSIQ, FMSG, LPATH, FREAD, PEEK.
## Build 126
uini_ext.c: UTF-16 INI files for GetPrivateProfileStringW/IntW and WritePrivateProfileStringW (NSIS 3 InstallOptions).
actctx_ext.c: activation contexts (accepted, no effect), CoGetContextToken/CoGetInterceptor (E_NOTIMPL), ShellExecute
"runas" as the default verb. installer_ext.c: RtlGetVersion through the program's configuration. kexnt.c: NTDLL loaded
in every modern process. msicompat_ext.c: "system32" folders of downlevel merge modules -> SYSTEM. kexaudio: Release
waits for the engine thread. kexsetup: KnownDLLs for every API-set name (SYSTEM copies win over app-local ones, as on
Windows 10), *\VC_REDIST.X86.EXE = WIN7, a Windows 10 ucrtbase.dll into SYSTEM (private CD).

## Build 127
Click timeline for Chrome/Discord (diagnostic). prof_ext.c writes KEXTL_<prog>.LOG (per-second CPU, page-ins, main
thread state and location, IPC traffic, pipe message wait max / >300 ms count, pipe mutex wait) when KexNG\Profile=1.
pipe_ext.c stamps each ring piece with GetTickCount at write (RING.mt[NP_MQ], arena v4) and measures at read.
gdiguard_ext.c logs mouse-button messages at DispatchMessage with their age. chrvar.c mode 15 (CHRVAR8) = remote
debugging only plus the page probe (KEXCLICK/KEXGAP/KEXLATE/KEXLONG/KEXEVT) on the same local clock.

## Build 128
- net_ext.c: GetAdaptersAddresses (Vista IP_ADAPTER_ADDRESSES layout) built from Windows 98's GetAdaptersInfo +
  GetNetworkParams; if_indextoname/if_nametoindex. Needed by WebRTC (ICE host candidates) and net::GetNetworkList.
- gdiguard_ext.c kexg_dispatch: BitBlt/StretchBlt rop & 0x3FFFFFFF (98 copies nothing with CAPTUREBLT/NOMIRRORBITMAP).
- laa_ext.c: kex_laa_release removes the process-list entry under the table lock (two-thread race).
- audio/kexaudio.c: capture endpoint ({0.0.1...} id, waveIn), IAudioCaptureClient, ISimpleAudioVolume,
  IAudioEndpointVolume, LOOPBACK clients and process loopback over the shared KXAUDIO_BUS (4 process slots, 16-bit
  stereo blocks of 256 frames tagged with their position on the timeGetTime x rate clock; writers = render engines at
  their play position, readers 60 ms behind), exported KexActivateAudioInterfaceAsync; stub MMDEVAPI.DLL ordinal 17
  forwards to it (stubs.txt: name@size%ordinal syntax in gen_stubs.py).

## Build 129-130
- ws_ext.c kex_ws2_getsockname (WS2_32 #6): 0.0.0.0 on a connected socket -> the adapter address that reaches the peer.
- crashlog_ext.c: c000001d at a VEX byte (C4/C5) is labelled as AVX on Windows 98 (no OS AVX state; Chrome's Opus
  chooses AVX2 from CPUID alone). kextest test_cpu_avx checks CPUID AVX/F16C/FMA vs XGETBV; the remedy is a VM CPUID
  mask, not kexnt code.

## Build 131
- ntldr_ext.c: LdrLoadDll/LdrGetProcedureAddress (resolved as the process via a SYSTEM-module return address),
  NtAllocateVirtualMemory, Nt(Un)MapViewOfSection, NtQueryInformationFile, Rtl* memory/PC helpers. ntcrt_ext.c: the
  116 C library names NT's NTDLL exports (lazy jumps into MSVCRT). psapi/: KernelEx's PSAPI rebuilt with
  GetModuleInformation/GetMappedFileName*/EnumProcessModulesEx/GetPerformanceInfo (KEXSETUP replaces PSAPI.DLL).
- Locks inside kexnt's machine-wide locks (2026-12-24): a thread that holds KXNP_LOCK, KXTOKEN_LOCK, ... cannot be ended (kex_mc_enter), but the
  OTHER threads of its process are. If one of them held a lock the first still needs, the machine-wide lock was lost: 40-minute stress run,
  every new browser stopped in CreateNamedPipe; owner thread in ring_consume -> kex_crashnote, spinning on the log's lock whose holder was
  dead. Rule: a process-local lock that is taken inside a machine-wide one must itself be held under kex_mc_enter, and its waiters must not stand
  in the queue protected (the crash reporter suspends threads while it holds the log lock). Notes: note_in / note_out, given up after 0.3 s;
  CS_IN / CS_OUT for g_ops_cs and g_lock_cs. probes/pipekill.c: old build lost the lock in round 2, new one 85 rounds.
  Second step, same day: the next stress run lost KXNP_LOCK again, now through iocp_ext.c's lock (worker -> complete -> iocp push). Instead of
  guarding 148 places, a spin lock now holds its owner's thread database address, and a waiter takes it over after 0.3 s when that thread is
  gone or marked as being ended (+44h 10000800h; `kex_spin_slow`, ntproc_ext.c). Processes left behind after each round of the stress run:
  before 12, 15, ... 99, now 0 or 1. The one: a helper thread created while TerminateProcess ran is missed by Windows 98; kexnt's pipe worker
  looks at the process database's mark (+20h 10000000h, `kex_proc_ending`) and leaves.
- Window stations and desktops (token_ext.c TUO) are counted from the handles and processes that exist (`uo_sweep`, before each new one):
  a process that ended kept its desktop's count, every browser start left one of 32 places taken, and after some 15 rounds of the stress
  run Chromium's sandbox stopped each start (error 11). probes/deskleak.c: old build fails at round 29, new one passes 250.
- imgsec_ext.c, large images on demand (2026-12-23): Chromium, Chrome and Edge map their main DLL (270 MB) as SEC_IMAGE at the start of every
  process, call PrefetchVirtualMemory and unmap it. The view was filled at once: 4.5 s, 270 MB of memory and of disk reads per process.
  Images of 32 MB and more are now only reserved; a vectored handler reads a 64 KB block when it is touched (`KexNG\ImgSecLazy`=0: as before).
  Chrome cold 29.7 -> 16.1 s, warm 8.6 -> 5-6 s. It also froze Windows 98 (memory snapshot): eight processes in that ReadFile, the one
  holding the VMM's critical section ran the others' disk events nested in its own wait. probes/lazyimg.c (bytes against the file, two threads).
- filever_ext.c, large files (2026-12-23): Windows 98's VERSION.DLL maps the whole file into the shared arena and fails with error 8 when a few
  hundred MB are in use. GetFileVersionInfoSize(Ex)A/W and GetFileVersionInfo(Ex)A/W then read the version resource with plain file reads and
  give Windows' functions a small temporary DLL with that resource alone, so the layout of the answer is Windows' own. Found on a clean disk:
  Edge's setup next to Google Chrome's still open installer stopped with 0xa0430233 (its version check of the 240 MB package). probes/verbig.c.
- peb_ext.c, large modules (16 MB of code and more; 2026-12-23): the places that read the PEB are looked up once in the FILE (1 MB blocks)
  and kept in `KexNG\PebSites` (value name: link time, checksum, image size, code size; at most 12 files); every place is checked again before
  it is used. Searching the loaded image read all of chrome.dll (270 MB) page by page: Chrome's first start after a restart 23 s, now 15 s.
- peb_ext.c: split TEB->PEB reads (mov r,fs:[18h] ... mov r,[r+30h]); kexnt.c full_init patches the mapped NT 6+
  modules before their DllMain; veh_ext.c DLL-entry hook patches non-SYSTEM DLLs before their DllMain;
  is_sysdir_dll resolves "\..\" (KnownDLLs paths). kex_vxd_log uses kex_spin_acquire (Windows froze).
- KexPatchNtModules starts kexnt when an api-ms shell loads into a Windows 98 program (shell exports bypass the
  gate). gate_ext.c: a "previous implementation" inside kexnt counts as kexnt-only; Windows 98 programs get a
  LoadLibrary wrapper that retries a failing full-path load with LOAD_WITH_ALTERED_SEARCH_PATH (private SxS DLLs,
  LAV Filters); the kexnt loader does the same for modern programs.
- manifest_ext.c: comctl32 6 manifest -> InitCommonControlsEx at process start (7-Zip SFX progress dialog).
- tpwork_ext.c: thread-pool work/wait objects, CreateFile2, CopyFile2, GetNativeSystemInfo, GetVolumePathName,
  K32QueryWorkingSet, GetLastInputInfo. sysinfo_ext.c: K32GetMappedFileName/GetProcessImageFileName as NT paths.
- mem_ext.c: VirtualQuery(Ex) reports MEM_IMAGE for module pages (VCRUNTIME140 _except_handler3 rejects __try scope
  tables that are not MEM_IMAGE -> every such __try was skipped on 98: Pale Moon's SetThreadName crash).
- lockfile_ext.c: UnlockFileEx says ERROR_NOT_LOCKED (158) like NT; closed handles forget their shared-lock bytes.
- sysdll_ext.c: SHGetFolderPath/SHGetSpecialFolderPath for CSIDL 0x26/0x2A/0x2B/0x2C/0x29 (Windows 98 refuses them);
  CoGetApartmentType answers from a CoInitializeEx probe (Firefox mscom assertion).
- gecko115_ext.c: Firefox 115 / Inno Setup 6.4 / Chrome setup imports (Nt/Rtl, Cred*, Reg*KeyValue/Tree,
  CryptBinaryToStringW, WSCGetProviderInfo, touch/gesture, DPI, GetThreadUILanguage, GetSystemTimes, _allshl etc.).
- chrome_ext.c: GetVolumeInformationByHandleW. procspawn_ext.c: failed CreateProcess noted; error 31 keeps a copy
  of the program as %TEMP%\KEXFAIL31.EXE for the import check.
- stubs: dwmapi iconic/thumbnail calls, ktmw32.dll, shcore.dll, ncrypt (BCrypt*/NCryptDecrypt/DeleteKey),
  bcrypt hash calls, propsys schema calls, winhttp options.
- kexsetup: rules VC_REDIST.X86.EXE / FIREFOX?SETUP / FIREFOX?INSTALLER / K-LITE_CODEC_PACK_* = WIN10_21H2,
  PALEMOON-*.EXE = WIN7; KernelEx's own "*\FIREFOX SETUP *.EXE" = WINXP retargeted (restored on uninstall);
  KnownDLLs DWrite -> the Windows 10 DWrite.dll when installed.
- Later in 131: combase.dll / windowscodecs.dll stubs (Firefox 160 xul.dll imports them statically), api-set shells
  version-l1-1-1, psapi-l1-1-0, libraryloader-l1-2-1, heap-l2-1-0, rtlsupport-l1-2-0, path-l1-1-0 (PathCch*);
  userenv.dll = KernelEx's userenv.c + userenv_ng.c (EnterCriticalPolicySection) installed into the KernelEx folder
  like PSAPI (USERENV.ORG kept); filedlg_ext.c CoCreateInstance retries with context & 7 when OLE32 refuses newer
  bits; kexsetup *\FIREFOX.EXE (KernelEx's DCFG1) -> WIN7, Chrome setup rules.
- Final 131 (2026-11-21, see analysis/b131_findings.md 26-31): the full kextest hang at [DirectWrite] came from the
  test-CD diagnostics, not from 131's code or the VM's installs. (a) KEXTRACE's file lock and the VxD-trace table lock
  were bare spins; ExitProcess terminated the vxd_flusher thread while it held the KEXTRACE lock (and the profiler's
  sampler can suspend a holder) -> the next locker spun forever: a process that loaded the Windows 10 DWrite.dll could
  not exit (Trace=1). kexnt_common.h kex_spin_try: kex_trace_raw drops a line after 500 ms, kex_vxd_log a sighting
  after 200 ms. (b) The VxD-call trace hook (kexnt code on every thread inside KERNEL32) together with the profiler's
  25 ms SuspendThread sampler froze Windows 98 (Trace=1 + Profile=1): with the profiler running the VxD-call trace is
  no longer installed (crashlog_ext.c; KEXTRACE says so). (c) sec_ext.c kex_CloseHandle: CloseHandle(NULL) goes
  straight to Windows - kexnt's handle tables mark empty slots with 0 and kex_dir_close dereferenced 64 NULL
  OVERLAPPEDs (Firefox 115 mozglue page fault); dirhandle_ext.c ignores 0 too. Firefox 115 ESR now shows its window.
- kextest: [above 2 GB] takes kexnt's memory functions from WINDOWS\KERNELEX\KEXNT.DLL (the copy the process runs on;
  its second copy kx refused blocks the system copy had lent - the old "pre-existing" failure); a failed commit no
  longer crashes kextest. New diagnostic modes: "kextest only NAME..." (chosen tests in order; "mods" = module list,
  "hangdump" = KEXHANG thread dump), "kextest dwstep N", "kextest loadlib DLL...". KEXDBG -stall N: reports every
  thread when the debuggee sends no debug event for N s.

## Build 132
- msicompat_ext.c / slip_ext.c: .NET 3.5 SP1 installs to "Setup complete" on Windows 98 SE. New subsystem:
  Windows Installer 3 patch slipstreaming (kex_slip_install in slip_ext.c). When a program calls
  MsiInstallProductW with a PATCH= list, the hook:
  (1) opens each .msp patch with StgOpenStorage,
  (2) extracts transforms from the patch's summary stream and applies them to a copy of the base .msi,
  (3) copies each patch's cabinet streams into the merged package (naming them KX98P_CABn),
  (4) rewrites the Media table so the merged package is self-contained with all patch cabinets embedded,
  (5) calls real MsiInstallProduct on the merged package at %WINDIR%\KEXMSI\<name>_kx98p.msi.
  Also added: prntvpt.dll stub (skips XPS print update that aborts on Windows 98),
  QueryServiceConfig2W/A stubs (WixCA custom action), PROCESSOR_ARCHITECTURE=x86 supplied to env_ext,
  MsiDetermineApplicablePatches stub (returns all patches applicable in given order).

## Build 133
- slip_ext.c: Fix .NET 3.0 SP2 partial install. Root cause: .NET 3.0 patches embed their cabinets under
  MSI-encoded stream names whose first decoded byte is <= 0x20 (space), which the build 132 filter
  `if (an[0] > ' ')` rejected. All patch cabinets were silently skipped, leaving only the base .msi's WCF
  files; WPF, WF, Windows Communication Foundation Setup (WCS) and XPS components were never installed.
  Fix: replace the MSIDBOPEN_PATCHFILE + _Streams MSI API path with direct IStorage stream enumeration
  (IEnumSTATSTG) and MSCF magic detection (first 4 bytes "MSCF"). The name filter is removed entirely;
  cabinet streams are identified by content, not by name. MSIDBOPEN_PATCHFILE (value 32) is a WI 3.0
  addition not reliably available on Windows 98's MSI 2.0; IStorage enumeration avoids it.
  CoTaskMemFree for STATSTG::pwcsName loaded lazily via kex_sysproc.

## Build 134
- slip_ext.c: Fix .NET 3.0 WF/WPF/WCS/XPS components still not installing after build 133. Root cause:
  DOTNETFX35.EXE makes a second MsiInstallProductW call for netfx30a_x86.msi WITHOUT PATCH= (a chain
  verify/repair pass after the .NET 3.5 SP1 MSI completes). kex_slip_install returned FALSE (no PATCH=),
  so conv_w processed the original D:\ extraction MSI and created netfx30a_x86_kx98.msi beside it on D:\.
  But the MSI source cache from the first (PATCH=) install registered the package as netfx30a_x86_kx98p_kx98.msi
  in %WINDIR%\KEXMSI\. The name mismatch caused error 1316 on the second pass, aborting the component
  install phase that would have written WF/WPF/WCS/XPS.
  Fix: in kex_slip_install, when no PATCH= is in cmd, check if %WINDIR%\KEXMSI\<basename>_kx98p.msi
  already exists. If it does, return it as the new package so conv_w produces %WINDIR%\KEXMSI\..._kx98p_kx98.msi
  - matching the registered name. kex suffixes (_kx98p, _kx98) are stripped from the basename before the
  lookup so the check is correct even if the caller passes an already-processed path.

## Build 135 (withdrawn) and Build 136

Build 135 rewrote "NOT Version9X" component conditions on a guess; the KEXMSI.LOG of the next run showed the merged
.NET 3.0 package has no such conditions. Build 136 reverts it.

Build 136 fixes the real cause of the missing WPF/WF/WCS/XPS files. `merge()` in slip_ext.c extracted every patch
transform to the same temporary .mst file. Windows Installer 2.0 keeps an applied transform file open until the database
is closed, so writing the next transform over it failed with STG_E_SHAREVIOLATION (80030020) and only the first patch
(WCF) got its File/Component rows; the other nine patches' cabinets were embedded but nothing referenced them. Proven
with probes/msslip.c (a C:\SLIPONE.FLG flag makes it reuse one file): one file -> File stays at 52 rows and every later
copy fails with 80030020; one file per transform -> File grows to 144 rows. Fix: one GetTempFileName per transform,
all deleted after the database is closed. Verified in the VM: the merged netfx30a package grows to 16,265,728 bytes and
its WPF components (font cache service) are installed.

Open after 136: .NET 3.0 SP2 install stops at the WiX custom action ExecSecureObjects
("Error 0x80070103: failed to process CustomActionData", data "FontCache3.0.0.0\tServiceInstall\t\tINTERACTIVE\t16"),
which sets the ACL of the PresentationFontCache service. A package merged by build 134/135 is stale: uninstall .NET 3.5
SP1 and 3.0 SP2 and delete %WINDIR%\KEXMSI\netfx30a_x86_kx98p*.msi before reinstalling.

## Build 137

.NET 3.0 SP2 (and so .NET 3.5 SP1) installs completely; WPF/WF/WCS/XPS assemblies are in the GAC.

1. WiX CustomActionData delimiter (msicompat_ext.c kex_MsiSetPropertyW / kex_MsiGetPropertyW, MSI ordinals 145 / 74).
   WiX joins CustomActionData fields with MAGIC_MULTISZ_DELIM = 128 (U+0080, wcawrap.cpp). Windows Installer 2.0 on
   Windows 98 keeps properties as ANSI text; U+0080 has no code page 1252 character and is stored as '?' (0x3F bytes in
   KXMSI.LOG). WcaReadStringFromCaData then finds no delimiter, the second field read returns E_NOMOREITEMS
   (0x80070103) and ExecSecureObjects logs "failed to process CustomActionData" (ExecXmlConfig failed the same way).
   Fix: MsiSetPropertyW stores U+0080 as the character of ANSI byte 0x80 (computed at runtime, used only if it
   round-trips; U+20AC on 1252); MsiGetPropertyW("CustomActionData") maps that character back to U+0080. A genuine
   euro sign inside a WiX CustomActionData would also be read back as a delimiter.
2. WiX ServiceConfig (msicompat_ext.c drop_service_config, applied in convert() to NT-only packages). Windows Installer
   on 9x skips ServiceInstall/ServiceControl; ExecServiceConfig then failed on OpenServiceW (error 120) for
   FontCache3.0.0.0 and rolled the install back. The ServiceConfig rows are deleted from the converted copy, so service
   configuration is skipped like service installation. No service API changed for other programs.
Probes: svcacl.c (service/ACL calls on 98: OpenServiceW, LookupAccountNameW, SetEntriesInAclW by name all return 120),
tail.c (copy the end of a big log: uploads of several MB hang the VM's agent link).

## Build 138 - .NET runtime stress test (probes/dotnet)

Suite: probes/dotnet/{core20,net35,wf,wcf,wpf,xps,winforms}.cs with T.cs (PASS/FAIL per check, C:\T\<NAME>.LOG),
built in the VM with the 3.5 csc and response files (*.RSP, BUILD.BAT). Results on build 138: CORE20 25/25, NET35 10/10,
WINFORMS 2/2. Each fix was proven first:
- CryptoAPI: .NET 2.0 SP2 asks for PROV_RSA_AES (24) on "XP" (crash note: type 0x18, error 80090017; probe cryptprov.c:
  Windows 98 defines types 1, 3, 13). stubfix_ext.c falls back to the Enhanced RSA provider (type 1).
- Services: Windows 98 stubs (error 120) broke .NET's ServiceController and WCF's ServiceModelReg (probe iishelper.cs,
  smrcomp.cs). OpenService/GetServiceKeyName/GetServiceDisplayName -> ERROR_SERVICE_DOES_NOT_EXIST, CloseServiceHandle of
  the 0xCAFE manager handle -> TRUE.
- SystemParametersInfoW (spi_ext.c nt_default): XP defaults for 2000/XP GET actions 98 rejects (probe spiall.c).
- wpfgfx_v0300.dll static imports (KEXIMP): RTL bitmap functions, DbgPrintEx (cdecl), GdiEntry13; PresentationCore
  P/Invokes (strings of the WPF binaries): RtlAllocateAndInitializeSid/RtlInitializeSid/RtlFreeSid, Nt*Port (LPC: no
  port -> STATUS_OBJECT_NAME_NOT_FOUND / STATUS_NOT_IMPLEMENTED).
- LsaLookupSids, LsaGetLogonSessionData (lsa_ext.c), LsaFreeReturnBuffer frees them.
- WPF FileMapping.Commit: kexnt refused VirtualAlloc(MEM_COMMIT) in the shared arena, and the program's own view was
  not recognised because a view mapped with size 0 was recorded as 0 bytes (shm_ext.c view_add). Probe fmap.cs.
- Event log: RegisterEventSource/ReportEvent write to the KEXCRASH log (that is how the CLR's "Unrecoverable system
  error" of the WPF run was seen).
VM note: machine.config of run2 held .NET 3.5's <system.serviceModel> block without 3.0's declarations (ServiceModelReg
had failed in the 3.0 install). The block was set aside (C:\T\MACHINE.BAK) and the declarations were written by the
WCF ConfigurationHandlersInstallComponent (probe smrcomp.cs).
Open: WPF/XPS CLR fatal error during XAML parse (C++ exception from MSCORJIT first), WF InitializeProcessSecurity NRE,
WCF net.tcp client connection refused, ServiceModelReg "The handle is invalid".

## Build 139 - sockets on completion ports for .NET (sock_ext.c)

Cause (build 138 analysis): .NET on "NT" binds every async socket to its completion port and accepts with AcceptEx into
a pre-created socket; Windows 98 has neither (probe wsaov.c: AcceptEx -> WSAEOPNOTSUPP, SO_UPDATE_ACCEPT_CONTEXT ->
WSAENOPROTOOPT; overlapped WSARecv/WSASend do complete through their event). Socket.BeginAccept threw
PlatformNotSupportedException and WCF's net.tcp listener faulted (probes dotnet/wcfhost.cs, sockiocp.cs).
sock_ext.c, active only when MSCORWKS.DLL is loaded:
- iocp_ext.c completable() lets such a socket join a port; kex_iocp_is_assoc().
- ws_ext.c's WSARecv/WSASend/WSARecvFrom/WSASendTo call kex_sock_ov_pre/post: an event (pool) in the OVERLAPPED,
  watcher threads (8 x 62 slots) wait, WSAGetOverlappedResult, restore hEvent, kex_iocp_done2 queues the packet.
- AcceptEx: worker thread select()+accept() (+ first recv if data was asked for), address blocks tagged "KXAX" that
  GetAcceptExSockaddrs reads, map program socket -> accepted socket, Offset/OffsetHigh = KXAX/error so
  WSAGetOverlappedResult can answer, packet on the listening socket's port.
- Every socket call .NET P/Invokes (probe dotnet/pinvokes.cs) translates through the map (by-name routes in
  kexnt_targets.txt, MSWSOCK added); select maps fd_sets both ways; closesocket closes the accepted socket and the
  placeholder; setsockopt SO_UPDATE_ACCEPT/CONNECT_CONTEXT -> success.
Results: sockiocp 5/5, WCF 6/6, CORE20 25/25, NET35 10/10, WINFORMS 2/2, kextest 845/0.

## Build 140 - WPF

Probes: dotnet/wpfstep.cs (WPF start-up in logged steps), fcache.cs (WPF font cache internals via reflection),
fmap.cs, d3dnet.cs + d3dp.c (Direct3D 9 from .NET vs a Windows 98 program).
1. Font cache: "Unrecoverable system error" (WPF Invariant -> FailFast) inside new ElementCacher. Its one VirtualQuery
   of the view (crash-note diagnostic) got MEM_PRIVATE and AllocationProtect PAGE_NOACCESS from Windows 98; NT says
   MEM_MAPPED and the view's protection. Measured: either value alone still failed; both -> FontFamily works.
   mem_ext.c fix_type, .NET processes, the program's own views (kex_shm_in_view).
2. Direct3D: Direct3DCreate9 worked in a Windows 98 program and crashed in a .NET one, in SoftGPU's MESA3D.DLL
   reading a critical section the Windows 98 way (offset 4 = pointer; NT's LockCount -1 there). Build 132 gave every
   section of a .NET process the NT layout; now only sections made by MSCORWKS/MSCORSVR/MSCORJIT/CLR/CLRJIT/MSCOREE
   (ntcs_ext.c nt_caller, caller's module, cached; InitializeCriticalSectionAndSpinCount/Ex pass their caller).
3. uxtheme.dll (KernelEx's, ../auxiliary/uxtheme): DllMain refused dynamic loads when GetVersionEx said < 5; outside the
   system folder its imports are never resolved by KernelEx, so it always saw 4.10 - WPF's UxThemeWrapper failed with
   ERROR_DLL_INIT_FAILED. Now also loads when kexnt's KexGateInfo says "modern program". Built with GCC (a GCC version
   of its naked-asm stub macro); KEXSETUP installs it, original UXTHEME.ORG.
Results: WPFSTEP 13/14, WPF 4/5 (window with animation/binding, XAML, layout, fonts), XPS 3/4, CORE20 25/25, WCF 6/6.
Open: WindowsCodecs (WIC) for RenderTargetBitmap/encoders; LocalPrintServer "parameter is incorrect"; WF.

## Build 210 - Microsoft Office 2010: setup, licensing, Word/Excel/PowerPoint/Outlook (office2007-finish merged)

Office 2010 Professional Plus installs with its own setup.exe (KEXSETUP rule WINXPSP3) and its programs run. The pieces,
each proven in VM 98f before the change (details in the commits and the source comments):
- Setup: MsiSourceListEnumSourcesA/W (msi.dll #263/#264 on Windows Installer 2.0), CompareStringA LOCALE_INVARIANT
  (ProcessBranding), recorded NT services run (svcrun_ext.c: StartService, dispatcher, SetServiceStatus, ControlService,
  SERVICE_CONTROL_SHUTDOWN at Windows shutdown), MOFCOMP.EXE stand-in where Windows 98 has no WMI (KEXSETUP installs it
  only if no MOFCOMP.EXE exists; WMI Core 1.5 rejects Office's MOF), NdrDllGetClassObject leaves fully compiled proxy
  files alone (WINMGMT crash), DeleteTimerQueueEx(INVALID_HANDLE_VALUE) use-after-free (KernelEx 4.5.2).
- Licensing (OSPPSVC/OSPPC): LocalAlloc 8-byte aligned fixed blocks (OSPPC's RPC reply reader refused 4-aligned ones ->
  random 0x8007000D), RpcAsyncCancelCall, GetCurrentHwProfile, ALLUSERSPROFILE, RpcServerInqCallAttributes,
  I_RpcBindingInqLocalClientPID, NTLM on ncalrpc dropped after RPC_S_UNKNOWN_AUTHN_SERVICE.
  First start after a restart ("cannot verify the license"): OSPPSVC loads its token store in its RPC interface
  security callback; Windows 98's RPCRT4 never calls such callbacks. rpc_ext.c now registers a copy of a program's
  interface (callback not in a system-folder DLL) whose dispatch entries call the callback first (RPCRT4 copies the
  interface again: record found by the dispatch-table pointer); inside the callback an unauthenticated ncalrpc call
  reads as WinNT/PKT_PRIVACY; RpcBindingInqAuthClientA now called with 6 arguments. StartService also returns only
  once the dispatcher took the service (KexAck handshake). KexNG\NoRpcSecCallback=1 = off.
- Programs: GetThreadIOPendingFlag, UserHandleGrantAccess (MSO.DLL), KEXSETUP rules for MSO.DLL/OFFICE14 programs and
  Office's own USP10.DLL; ModifyWorldTransform left/right multiply applied to text (PowerPoint slide text);
  CredMarshal/Unmarshal/IsMarshaledCredentialW (Outlook OLMAPI32).
- Outlook (2026-12-20): CLSID_ManualResetEvent/StdEvent objects (comsync_ext.c; "OLE registration error"); second
  MapViewOfFile of a file at a file offset (alias from the view's own page; VBE7.DLL); hang watcher never asks
  GW_ENABLEDPOPUP below the top level (Windows 98 USER loops forever with the Win16 lock -> desktop froze);
  GlobalSize = size asked for and CreateStreamOnHGlobal sets that size (Word's text stream got 1-3 junk bytes ->
  "POP3.@" in plain-text mail). POP3/SMTP account setup, send and receive verified.
- Title bar: MSO looks up SetWindowSubclass by name in COMCTL32; Windows 98's COMCTL32 5.81 exports 410-413 by ordinal
  only -> no subclass, standard caption. kexnt names SetWindowSubclass/GetWindowSubclass/RemoveWindowSubclass/
  DefSubclassProc (taskdlg_ext.c). Word/Excel/PowerPoint/Outlook 2010 draw their own title bar (red = unactivated).
- Diagnostics: NdrTrace, CryptoAPI in FileTrace, KexNG\TextTraceMax, hwbp export-located modules.
- Office 2007 rechecked on this code (98e): nine programs start, Repair completes. Known: Repair/updates with Groove
  running lose long file names (Windows Installer 2.0 for 9x writes WININIT.INI with short names).
- Tests: kextest 866/0 (98f, merged build); probes comevent, wordstream, subcls, twoview, sizes, hgstream, svcstart.

## Build 208 - GPU identification for modern programs; opt-in OpenGL layer; Mypal 78

Found on a real Windows 98 SE PC (Mobility Radeon 9000): Basilisk's about:support said "Blocklisted;
failure code BLOCKLIST_FEATURE_FAILURE_UNKNOWN_DEVICE_VENDOR" for every GPU feature, also with
layers.acceleration.force. Gecko's GfxInfo::Init (widget/windows/GfxInfo.cpp) never learnt the adapter. probes/gpuid.c
repeats its calls; each step proven on that PC and in the VM.
- dispdev_ext.c EnumDisplayDevicesA/W: Windows 98 gives DeviceKey relative to HKLM ("System\CurrentControlSet\Services\
  Class\Display\0001"); Gecko requires NT's "\Registry\Machine\" prefix and otherwise stops before it reads the PCI
  IDs (DeviceID "PCI\VEN_1002&DEV_4C66&SUBSYS_05311014&REV_02\000800" was there all along). Modern programs now get
  the prefix on the same key. The two names left the gdiguard pass-through list (data/user32_guard.txt, guard_gen.c
  regenerated).
- setupapi_ext.c SetupDiGetClassDevsW / SetupDiGetClassDevsExW / SetupDiGetDeviceInstanceIdW /
  SetupDiGetDeviceRegistryPropertyW: Windows 98's W forms fail with 120; its A forms work (that PC: DEVICEDESC, HARDWAREID,
  CLASS, CLASSGUID, DRIVER "Display\0001", MFG, instance ID). The W forms convert and call them; set handles and
  SP_DEVINFO_DATA stay Windows 98's. ID lists come back as REG_MULTI_SZ.
- dispdev_ext.c + token_ext.c: NT programs open HKLM\System\CurrentControlSet\Control\Class\<SPDRP_DRIVER>; Windows 98
  keeps that key under Services\Class and has no Control\Class at all. A modern program's RegOpenKeyExW of a
  Control\Class path that does not exist opens the Services\Class key of the same name.
- dispdev_ext.c + ntreg_ext.c: NT stores the INF's DriverVer version as "DriverVersion" in each driver key; Gecko
  blocks every feature without it (FEATURE_FAILURE_PARSE_DRIVER). For a key with an InfPath, RegQueryValueExW of a
  missing DriverVersion answers the version from that INF's DriverVer line (%WINDIR%\INF or INF\OTHER). That PC:
  "4.14.01.9129", the same as ATI2DRAG.DRV's file version. Nothing is written to the registry.
- loader_ext.c opengl_pick: Windows 98's OpenGL drivers stop at GL 1.x (Radeon 9000: GL 1.3.4067, ATI_fragment_shader, no GLSL,
  no FBO). An OpenGL layer DLL (GfxEx, formerly GL-Ex, a separate project) can be installed as HKLM\Software\KernelEx\KexNG
  "OpenGLLayer" = its full path. A modern program's LoadLibrary of opengl32.dll by name or from SYSTEM then gets that
  DLL. Not affected: Windows 98 programs, a program with its own opengl32.dll next to its EXE, static imports,
  data-file loads, and everything while the value is absent. probes/glpick.c + gllayer.c checked each case.
Tests (VM, run2 SNAP=1): gpuid.c as above; kextest 864/0.

Mypal 78.1.2 (Firefox ESR 78 base) on Windows 98 - it did not start, then could not save or quit (each cause proven on
the real Radeon 9000 PC with KEXCRASH / KexNG\FileTrace / KEXDUMP, and in the VM with a probe):
- keyedev_ext.c (new): NtCreateKeyedEvent / NtOpenKeyedEvent / NtWaitForKeyedEvent / NtReleaseKeyedEvent (NTDLL) as a
  per-process rendezvous (a release waits for a waiter as on NT), the RTL_RESOURCE functions RtlInitializeResource /
  RtlDeleteResource / RtlAcquireResourceExclusive / RtlAcquireResourceShared / RtlReleaseResource /
  RtlConvertSharedToExclusive / RtlConvertExclusiveToShared (NT's 56-byte layout, writers preferred, the owner may
  recurse), and OLEAUT32 SetOaNoCache (#327, no-op). mozglue/xul import them (CreateProcess error 31, then a
  MOZ_RELEASE_ASSERT). probes/keyedev.c (23 checks).
- shm_ext.c CreateFileMapping: NT takes an EMPTY name ("" / L"") as no name - every call a new section. Windows 98
  took "" as a real name, so every later section opened the first one: Gecko's freezeable shared memory (all created
  with L"") got a 251 KB section where it wanted 450 KB (MapViewOfFile error 8) and a string table read another
  section's bytes (crash at xul+1b3f744). "" is now unnamed. Events/mutexes/semaphores already behaved (probes/
  emptyname.c 9/9; freezemap.c, mapname.c, arenamap.c ruled out the other suspects).
- sharedel_ext.c kex_sd_move: Mypal's atomic-write helper creates X.tmp with GENERIC_WRITE only (share read|write|
  delete), writes, MoveFileW(X.tmp -> X) with the handle still open, and closes it afterwards. Build 147 copied the
  data through the program's handle - impossible without read access - so every such save failed
  (sessionCheckpoints.json, xulstore.json, extensions.json, times.json, containers.json, handlers.json, webext.sc.lz4
  never existed). The copy now reads
  through a separate read-only open of the file (the program shares read), and through the program's handle only when
  that open is refused. The failure note gives the real error and step (GetLastError was read after other calls).
- fpath_ext.c MoveFileW / MoveFileExW with a junction or link registered: they went to link_ext.c's MoveFileExA and
  returned from there without the FILE_SHARE_DELETE handling - a refused move stayed refused, and with
  MOVEFILE_COPY_ALLOWED (implied by MoveFileW) the open source stayed behind next to its copy. Now the same handling as
  without links; the move note is written on that path too. probes/sdmove.c (Mypal's exact sequence and the .NET ngen
  one).
- lockfile_ext.c - Mypal 78's shutdown froze ~1 minute and ended in its watchdog's MOZ_CRASH ("Shutdown too long,
  probably frozen"). Found step by step: toolkit.asyncshutdown.log (stderr via probes/logrun.c) showed every JS phase
  done; per-process KEXDUMP showed the main thread in nsThreadManager::Shutdown waiting for "BgIOThreadPool #1", which
  sat in kexnt's LockFileEx loop; the new long-wait note named the file: extension-store\lock.mdb (rkv/LMDB). LMDB
  opens its lock file with LockFile(0, 1) exclusive and downgrades with LockFileEx(SHARED, 0, 1) on the same handle,
  then UnlockFile(0, 1) - NT lets one handle hold both locks (two unlocks needed). kexnt tested the byte with a real
  LockFile, which failed against the handle's own lock, and the blocking call waited for itself. Now:
  - LockFile / UnlockFile go through kexnt (kexnt_targets.txt): the real locks they take are recorded, LockFile is
    refused while another handle holds a shared 1-byte entry (as NT), and UnlockFile releases the exclusive lock
    first, then the handle's shared entry, and answers ERROR_NOT_LOCKED (158) like NT;
  - a shared 1-byte LockFileEx on a byte the SAME handle holds exclusively is granted (recorded as a shared entry);
  - a blocking LockFileEx that waits 5 s writes one note: the file's path, range, flags, caller, and who holds it.
  probes/lmdblock.c (13 checks: the downgrade, a second handle, two unlocks, close) - hung on the old build on the
  real PC, 13/13 in the VM; on that PC Mypal now closes completely in ~21 s (twice), no watchdog crash.
- hang_ext.c: Gecko children write KEXHANG_<exe>_child_<pid>.LOG. Before, every child deleted the main process's
  KEXHANG_<exe>.LOG at start, and KEXDUMP's dumps of the three processes went into one file, interleaved.
- prof_ext.c: Gecko child processes ("-contentproc ... <type>") write KEXPROF_<exe>_<type>_<pid>.LOG; before, every
  Firefox/Mypal/Basilisk child overwrote KEXPROF_<exe>.LOG.

## Build 217 - printing and PDF export, repairs after an independent check

- PDF export lost every rotated shape: MSO.DLL inverts the DC's matrix with GDI+ in EMU (1/1524 pixel at 600 dpi, determinant 4e-7), and
  KernelEx-NG's gdiplus.dll called everything below 1e-5 singular; the clip region then stayed untransformed, half a point wide. Microsoft's
  inverts every determinant but 0 (probes/gdipinv.c). matrix.c GdipInvertMatrix, GdipIsMatrixInvertible, in double.
- Large bitmaps and Windows 98's descriptor table (LDT, 8192 entries for the whole system). Each DIB section needs an unbroken row of 64 KB
  selectors: a 3000 x 2250 slide 412, a page bitmap of Word 2010 2021. Deleted, they go to the 16-bit kernel's own free list, which hands
  out those freed last first: the next small object breaks the row, the next large bitmap finds none and Windows makes the table longer, for
  good. At 8192 large bitmaps fail (PowerPoint's notes pages lost their pictures after two or three prints), and new threads need an entry that
  was never in that list: after the first Word print with a picture 42 more threads for the whole system, for every program. Plain Windows 98
  programs do it, too (probes/ldtdib.c, thrmax.c). FreeSelector gives entries back to that list only; DPMI function 0001h hangs Windows
  (probes/selback.c). Three things keep the table short:
  - gdiguard_ext.c bd_delete: before a section of 8 MB or more is deleted, 60 tiny ones are made, and deleted after it. They are at the head of
    the list then and the row stays whole: 20 large bitmaps in a row 3072 entries instead of 8192 and a failure (probes/ldtpad.c), 6 ms each.
    (Earlier test builds kept deleted bitmaps for the next one instead; no longer.)
  - gdiplus.dll GdipGetDC / GdipReleaseDC: a bitmap in plain memory in a format GDI knows (large, or over memory of the caller) gets a DIB section with its own pixels
    for as long as the DC is out, and they are copied back; Wine gives a DC with a filler colour, so a program that copied from it got that. The DC is
    deleted before its bitmap: Windows 98 answers TRUE for deleting a selected one, but keeps it (also with alpha in build 215:
    16 rounds with 3000 x 2000 points filled the table). probes/gdipdc.c; kextest [gdiplus.dll].
  - gdiplus.dll: bitmaps of 8 MB and more in plain memory, GdipCreateBitmapFromGdiDib without a DIB section between. Two of the three page
    bitmaps of a Word print were ours.
  - GetDIBits maps the whole bitmap a second time however few lines are wanted: from a large section the pixels are copied (bd_copy, each
    entry compared with GetObject first, for Windows deletes bitmaps itself, too; probes/gdibmask.c), other bitmaps come in strips
    (big_getdib, probes/gdib.c).
  Ten Words, each printing a picture: table 4608, all pictures there. A program that ends without deleting its bitmaps still breaks its rows.
- Comments past 64 KB: Office hands each picture of a page to its PDF writer as one GdiComment with the uncompressed or lightly packed pixels.
  Windows 98 keeps only the size modulo 65536 of it and answers TRUE (probes/gdicmt.c), so every photograph was missing in PDFs, without a
  message, whatever its file format; flat drawings were small enough. cm_comment writes a mark, cm_close puts the data in its place in the
  finished metafile: SetEnhMetaFileBits up to 16 MB, a temporary file KXE*.TMP above (probes/emfbig16.c), deleted with the metafile.
  Limits: Publisher's PDFs still have no pictures (see there). With the HP DeskJet 500 as default printer Greek and
  Cyrillic text of a PowerPoint PDF is visible but cannot be searched; with a LaserJet or PostScript printer it can.
- Glyph numbers a font does not have, recorded into an enhanced metafile: GDI.EXE faults, with raster and TrueType fonts and in plain Windows 98
  programs, too (probes/rasgl.c); into a bitmap nothing happens. Word 2010 does it when Chinese text is fetched from the clipboard as a picture
  (numbers of the substitute font, none selected yet). glyph_limit puts the missing glyph in, as NT records it.
- Metafiles as pictures in PDFs were a blue rectangle, Office's stand-in when GdipDrawImage fails: METAFILE_DrawImagePointsRect refused a
  metafile with ImageAttributes. It is embedded now (colour changes of the attributes are not kept); one whose records do not add up is
  refused as before, inside it ended the whole export. A placeable WMF got the box of what is drawn for its frame and was stretched over the
  picture, on screen as well: SetWinMetaFileBits gets its size, and the bounding box is its window until a record says otherwise, as in
  Microsoft's GDI+ (probes/wmfframe.c, wmfdraw.c).
- Open: the first print of a picture from Word 2010 after long work in Office can leave the picture out, without a message. Its page bitmap needs
  about 2020 descriptors in a row (see "Large bitmaps" above); with the table at 6656 and 265 free at its end, 1801 were left up to 8192. After a
  restart, or once such a bitmap has been made, it works. Seen in 1 of 3 long series.
- Limit of Windows 98: StretchDIBits answers 0 when it should enlarge a picture more than about 32 times (13 points to 400 works, to 600 not).
- SetDIBits and GetDIBits of a large DIB section copy the pixels themselves (bd_copy; 16 bits, 24 and 32 also into each other). OLEAUT32's
  JPEG decoder writes a photograph row by row, and Windows 98 maps the whole bitmap for each: a 12 megapixel one took 3600 descriptors per
  Word, and after some exports it could not be loaded any more (probes/setdib.c: how rows are counted).
- gdiplus.dll blends in strips; on a printer every second strip goes first: Windows 98's PostScript driver joins strips that touch and loses the
  earlier ones (as in big_print).
- Endless recursion em_a -> guarded_in -> wx_text -> em_text for text outside the code page or glyph numbers under a transform (stack fault in
  Excel's PDF export of a chart with Greek labels): em_a's own call is marked EM_RAW.
- Text at the current position (TA_UPDATECP) under a transform was refused by wx_text outside metafiles, and Windows 98 drew it untransformed:
  Greek and Cyrillic pieces of a line, and the euro sign, are drawn so by Uniscribe. wx_text draws them and moves the position itself.
- bo_*: the entry for a window origin knows how deep the DC was saved; RestoreDC, ReleaseDC and EndPaint drop it, and
  bo_high one left over from a RestoreDC that did not come through kexnt. Before, 0,65536 also matched 0,0.
- big_print works out its strips in device pixels, uses the printer DC's text and background colours for one-bit pictures and counts their real depth.
- Metafiles with a screen DC as reference keep Unicode text, and glyph numbers without lpDx get their widths (Windows 98 records 0 at a font's
  first use); one made for a printer's memory DC has the printer's resolution;
  EnumEnhMetaFile past 16 bits scales the viewport (probes/emfwide.c), so LPtoDP keeps the DC's origin. GdiRealizationInfo numbers fonts by their file data, too.
- PrintDlgEx has "Current page" as a radio button of its own in Windows 98's dialog (prndlg_ext.c).
- fontsub.c: sizes that wrap at 32 bits and an empty last table are refused; cmap formats 0, 6, 12 are read (65,000 damaged fonts on the host
  with AddressSanitizer).
- Size of PostScript files: Windows 98's driver writes every 24-bit picture as hexadecimal text, 6 bytes a pixel, at any size and for its own
  programs, too; only one-bit pictures are run-length coded. Word hands over its picture already scaled to the printer (2351 x 1763 dots,
  25 MB).
- kextest "prnrepair", "bdjob".

## Build 217 - long sessions: what is lost for good

- **The hang watcher froze Windows (one of about 17 cold starts of Chromium on a busy PC).** hang_ext.c read the stacks of its own process with
  ReadProcessMemory. Windows 98 lets a thread of the process that is read do the copy (VWIN32 c02a1f0f), whatever it is doing: here the main thread, inside
  the FAT driver while loading a page of chrome.dll; the address asked for (a value in EBP that was no frame) lay in another page not loaded
  yet. The thread waited for itself, 15 more waited for the FAT driver. Now peek() copies on the watcher's own thread under an exception
  frame, and EBP is only followed inside the stack. Do not use ReadProcessMemory on the own process.
- **A thread that faults in its own exception handler while the program ends** (veh_ext.c leftover_loop, probes/exitloop.c). Windows 98 ends the other
  threads in ExitProcess, but not one that holds the loader lock (in a DllMain). If such a thread faults over and over until its stack is used up, it can
  never be ended: the process stays, and the restart of Windows hangs at a black screen (Microsoft Edge, 1 of some 110 runs). The fourth
  fault at the same place, each deeper in the stack, stops it: its loader lock is given back and the thread ends itself (put to sleep in the
  middle of an exception it is not ended by Windows). The exit counts from the first instruction of kex_ExitProcess: writing the log and Windows' own
  mark come later. In a program that is not ending the same loop ends the program after 100 rounds, as NT does when the stack is used up.
- **The end of a program runs in NT's order** (ntproc_ext.c kex_exit_end_others, probes/lastdet.c). Windows 98's ExitProcess marks all threads for their end,
  the calling one too, and the DLLs' process detach runs on whichever dies last; NT ends the others first and detaches on the caller. OLEAUT32's
  helper thread was the last one in 19 of 41 runs of Excel 2010 as a chart server: OLEAUT32's detach waits for that very thread, EXCEL.EXE stayed
  with one thread, and Windows did not shut down any more. kex_ExitProcess now ends the other threads and waits for them (2 s at most for all; one in a
  DllMain cannot be ended), then calls Windows. lastdet: detach on another thread 20 of 20 before, 0 of 20 now. KexNG\ExitEndThreads=0: as before.
- **Chromium starts without a page on a very busy PC: Chromium's own limit, not a lost message.** Beside a program that takes two thirds of the
  processor about one start in four (builds before and after 216) ends with "Untitled - Chromium" and no page. Every operation of the network service's
  pipe was recorded: it talks with the browser from its first message on and is still reading when it ends itself, 14.7 s after that message; Chromium
  gives a new child process 15 s to be connected. A second service is started, the pages' requests of the first are gone. Not the locks: a build without
  kex_xlock does it too, and priority at the locks (tried, taken back) did not help; not ImgSecLazy.
- **Module list** (peb_ext.c make_ldr_entry): a module unloaded by another thread between the Toolhelp snapshot and the look at its headers crashed
  Word, PowerPoint and Publisher 2010 at their start now and then (80010105 for the program that started them).
- **Integer atoms** (uilimit_ext.c): KernelEx's AddAtomW, FindAtomW, GlobalAddAtomW and GlobalFindAtomW read MAKEINTATOM(n) as the address of a text.
  Access 2010 crashed whenever it opened an existing database (AddAtomW(MAKEINTATOM(0x422))).

- laa_ext.c: blocks above 2 GB of an ended program could stay for ever. The table of lent blocks lived only as long as a program that
  used it, and "has the owner ended" was asked by process id, which Windows 98 gives to the next program at once. Measured: 8 MB per run
  when the only large-address-aware program ends; 8 MB as long as a program with the same id runs (probes/laapid.c). Now KERNEL32.DLL's
  process holds the table and a handle to the process object of every lender (second table KXLAA_OWNERS): while that handle exists Windows
  does not give the id away, and "ended" is read from the object itself. No handle inside the lender matters, so a program that closes a
  handle twice loses nothing; a sweep never touches the blocks of its own process. Every kexnt program sweeps once when it starts (2 s limit
  for the lock); what the last one leaves is given back then. KXLAA_TABLE has the layout and version of build 215 and must keep them: an
  older kexnt.dll runs beside a new one between an update and the restart. The block count is counted again at every sweep.
- KEXALIAS.VXD 7: a program that ended without unmapping its second views (killed, crashed, or simply not unmapping) left them for
  ever, 60 KB more than their size each. Measured: SharePoint Workspace 2010 lost about 4 MB of shared arena per end by force
  (KexNG\FileTrace shows the same addresses). Windows closes the device handle of every process that ends and sends DIOC_CLOSEHANDLE;
  the VxD now keeps the owner of each alias and removes them then. The section may be gone by that time, so its pages are unlocked
  only while they are still the ones the alias shows. CloseHandle, NtClose and DUPLICATE_CLOSE_SOURCE on kexnt's own device handle are refused. probes/aliasend.c;
  kextest [second views of an ended program].
- mem_ext.c: VirtualQueryEx, VirtualProtectEx (and NtQueryVirtualMemory) with a process that has ended. Windows 98 reads through its first
  thread without asking whether there is one, and faults in the caller holding KERNEL32's lock; Chromium's crash handler did it and all of
  Windows stood still. kexnt asks first, under the same lock (the one VirtualQueryEx itself takes), and keeps it until the call is over:
  ERROR_ACCESS_DENIED as on NT. VirtualAllocEx refuses an ended process too. probes/deadproc.c tried 24 such functions, no other faults;
  kextest [a process that has ended]. The old protection goes to a variable of ours first: a bad pointer of the caller would fault with the
  lock still held (kextest [bad pointers and small buffers]). A process that is just ending by
  itself: ExitProcess marks it ([pdb+22h] bit 7) and waits for the lock, while the ring-0 half of the call waits for its thread. Windows' own
  function hangs there (probes/conkill.c ask: 4 of 4 runs, a plain Windows 98 program), often all of Windows with it, or a console window is
  left behind that blocks the next restart. A marked process is refused now. What stays open is the moment between our look and the call:
  kextest "laa hard" (asks without a pause) finished in all of 22 fresh starts, but one window was left and three of the restarts that followed
  did not come back; the normal test pauses 5 ms: 12 of 12 starts and restarts right.
- fmtmsg_ext.c, res_ext.c: FormatMessageA/W, FindResource(Ex)A/W and EnumResourceNamesA/W translate the handle of the NTDLL stand-in
  (ntfacade_ext.c); Windows faults with a module handle it does not know. Chromium's crash handler came there once the query above no longer
  faulted. FROM_HMODULE with FROM_SYSTEM goes on to the system's texts as on NT, unless only the caller's buffer was too small.
- KXSBX.VXD 3 (build 216 had a version 2 without this): Windows restarted by itself while Chromium was starting. IFSMgr_InstallFileSystemApiHook blocks; when two processes registered at
  the same time and none was registered yet, both installed the file-system hook. The hook's "next" was then the hook itself, the next file
  operation overflowed the ring-0 stack, triple fault. One thread at a time installs hooks now, the file-system hook stays installed (as the
  registry hooks did already), the driver refuses to be unloaded once it has hooks, and the path set of a registration is chosen under
  the same lock. probes/sbxtoggle.c registers and ends processes as fast as possible beside programs that read files: the old driver
  went down in one run of 100 s.
- token_ext.c: the descriptors of named objects. The table had 96 entries, and those of programs ended by force stayed for ever; once it was full,
  sandboxed Chromium was refused its own pipe (FATAL platform_channel.cc:112) and showed no page. A full table is now cleared of entries whose object is certainly gone (another type in the object's first byte, or no
  reference), and a second section holds 256 more. The sections' names carry the layout (TTAB_NAME): builds up to 216 cleared a table of another
  layout, the smaller one of an older kexnt.dll running beside even past its end. In doubt an
  entry stays. kextest [descriptors of named objects, table full].
  The 32 records of window stations and desktops had the same fault (after about 25 starts of sandboxed Chromium, most of them ended by force:
  no desktop, error 8, FATAL sandbox.cc:71); when they are used up, those no living handle or process names are removed (uo_gc).
- "This program is not responding" with an empty title at a restart is SharePoint Workspace 2010 (GROOVE.EXE) with one of its dialogs open:
  it answers WM_QUERYENDSESSION with a message box of its own ("Please close all SharePoint Workspace windows before exiting") and does not
  return until that is closed. The program's own doing; Cancel, then close its dialog. MSOSYNC.EXE's hidden COM window does not answer either
  (probes/endask.c; a thread of CSI.DLL that waits without a message loop), but Windows 98 goes on without a box: 17 of 17.
- CreateProcess error 8 and no more threads: Windows' table of 8192 selectors is full, about 4.3 selectors per thread (probes/thrmax.c).
  About 1545 more threads after a start, 970 to 1275 with Office and a browser open; the same with 512 MB and 1 GB of RAM (without
  MaxFileCache, full disk cache; the limit with that line set was not measured).
- Windows 98's own losses, the same with plain Windows 98 programs: 1 MB of shared arena for every program that is killed after it opened
  or listed printers; one LDT selector for every thread that waits in GetMessage when its process ends. The LDT has 8192 entries for the
  whole system: with about 7565 in use every CreateProcess failed with error 8 (probes/selleak.c).
- The PC stands still at the first Chromium start under load (six ngen.exe): Windows' own FIOLOG.VXD (TASKMON's log of program starts,
  C:\WINDOWS\APPLOG). A thread faults on a page of a mapped file, VFAT takes the volume lock, FIOLOG writes a line to a log whose file handle is
  already freed; VFAT then waits on an id nobody signals (0x64 where the freed block is zero) and never gives the lock back: 14 or 15 threads
  wait behind it. Build c19 2 of 10 Windows starts, build 215 2 of 7; no driver of ours on the stacks. Without TASKMON: not measured.
  Build 215 also froze once with an ngen.exe thread owning KERNEL32's lock; cause unknown, not seen in 10 starts of c19.
- probes/soakmon.c logs arena, LDT, resources, memory, processes; probes/soakcyc.c runs a program N times and ends or kills it.

## Build 217 - printing, second part: names, print dialogs, keys

- spool_ext.c: dmDeviceName is the printer's name for a modern program (Windows 98 has the driver's there; the common print dialog then
  chose the wrong one of two printers with one driver; probes/prndm.c) in DocumentPropertiesA/W, GetPrinterA/W, EnumPrintersA/W, and
  goes back to the driver's name on the way down. OpenPrinterW answers 1801 for an unknown name (Windows 98: 87 or 2).
- The NT printer keys are brought up to date through RegOpenKey(Ex)A/W and RegCreateKey(Ex)A/W, also below an open parent key; only
  values that begin with "winspool," are ever removed (token_ext.c, kex_prn_regkeys).
- prndlg_ext.c: PrintDlgA/W, PageSetupDlgA/W, PrintDlgExA/W for NT programs. PrintDlgEx, which Windows 98 does not have, shows PrintDlg.
- ndr5_ext.c: a NULL element inside existing array memory is allocated; a sender's count is checked against the data that is there
  also when BufferEnd is not set; RPCRT4 unloaded and loaded again is patched again.
- sysdll_ext.c: GdiIsMetaPrintDC, GdiIsMetaFileDC, GdiIsPlayMetafileDC. Office 2007's OGL.DLL calls the first without a check: Word, Excel and
  PowerPoint 2007 hung when they printed a chart or shape to a LaserJet. The answer matters: Windows 98 records a LaserJet page as an EMF
  (probes/metaprn.c), so it is TRUE there; with a plain FALSE the frame was printed and the bars were not.
- reloc_pad.py keeps the PE checksum right.

## Build 217 - Publisher 2010

- Crash after "Blank A4": StgCreateStorageEx (stgex_ext.c). Page out of sight and not to be scrolled to: SetScrollInfo & co. with SB_CTL on
  a scroll bar of the program's own window class; NT sends such a window the SBM_ messages (probes/sbctl.c; gdiguard_ext.c own_scrollbar).
- Pictures missing on paper: window origins beyond 16 bits. Windows 98 draws rightly modulo 65536 but answers GetWindowOrgEx, GetClipBox
  and DPtoLP without the high part (probes/bigorg.c; bo_*).

## Build 217 - large pictures to a printer (PowerPoint 2010 notes pages)

- Notes pages were blank on screen and paper. With the font functions below they are drawn, but the slide on them goes to the printer as one
  StretchBlt of 3006 x 2256 x 24 bits. Above about 15 MB Windows 98's LaserJet driver gives up (EndPage -1) and its PostScript driver writes a
  picture without data, which spoils the job (probes/prnblt.c). big_print (gdiguard_ext.c) cuts StretchBlt/StretchDIBits from 8 MB on.
- The strips must not follow each other: the PostScript driver joins strips that touch and loses the earlier ones (probes/prnband.c: seven of
  nine lost); every second one first, all arrive. StretchDIBits is cut with any raster operation: PowerPoint also prints the slide as a
  mask and a picture, and the second one made EndPage fail on the LaserJet.
- The notes' text and page number were lost through the missing transform, see point 9 below.

## Build 217 - PDF export of Office 2010 (all programs)

- Never worked before: Publisher and Word ended with 80004005 or crashed. Eight causes in a row, each measured:
  1. ExtTextOutW/TextOutW into an enhanced metafile made for a printer: GDI.EXE faults (probes/emftext.c). Recorded as characters of the
     font's code page, else as glyph indices; for these Windows 98 writes the record but answers FALSE, and zero widths without lpDx (em_*).
  2. EnumEnhMetaFile with a rectangle beyond 16 bits: ERROR_INVALID_DATA (probes/emfenum.c); given divided, LPtoDP counts it in.
  3. EnumEnhMetaFile puts the scale into the DC only when a drawing record is played (probes/emfmap.c): Word's text was a fifth of its size.
  4. LPtoDP keeps 16 bits of its input: Word's clip region of +-4194304 became empty (map_call).
  5. GetOutlineTextMetrics leaves offsets past the end of a buffer without room for the names; NT answers NULL (otm_call).
  6. GdiRealizationInfo is missing: Office's own USP10.DLL failed every Script* call with ERROR_PROC_NOT_FOUND, and KernelEx's glyph
     functions, which use the loaded USP10, with it (probes/glyphi.c). GetCharABCWidthsI asked by such a USP10 comes from the outlines:
     KernelEx's version asks USP10 again, without end.
  7. GetFontUnicodeRanges answered 0; MSO.DLL then read behind an allocation of 0 bytes. From the font's cmap (fontinfo_ext.c).
  8. No FONTSUB.DLL: CreateFontPackage is written anew (stubs/fontsub.c), installed like a stub DLL.
  9. Text under a world transform (ModifyWorldTransform) came out at the untransformed place: the replacement for point 1 has to go through
     wx_text (em_out), and in such a metafile wx_text also serves text at the current position (TA_UPDATECP, Uniscribe's later pieces).
     Without it the labels of Excel's charts were missing on a LaserJet and lay on one point in the PDF.
     A plain transform (WXREC.plain) stays in the metafile's own mapping, which its records carry. KernelEx's SetWorldTransform_NT writes the
     map mode straight into the DC object, so no SETMAPMODE record was made and a scale was lost: swt_call sets the mode through Windows
     first. CloseEnhMetaFile ends the DC's record; the next metafile got the same handle and with it the old transform.
     kextest "emfxform" works out the places from the metafile's records (24 ways to set a transform, SaveDC/RestoreDC).
- Limits: Publisher's PDFs lack pictures, shapes, table lines and WordArt (their places stand in comment records in full 32 bits,
  while Windows 98 keeps 16 in the others, probes/emfbig.c; taking the comments' places modulo 65536 did not bring them back, the
  cause is open). Word, Excel and PowerPoint: photographs were missing until "comments past 64 KB" (build 217, repairs above).

## Build 217 - Office 2010: Clip Organizer, Outlook's search box, MSOSYNC

- Clip Organizer (MSTORE.EXE + its database server MSTORDB.EXE) "cannot complete the operation, 0x80004002" at every start: it uses OLE DB 2.5
  row objects between two processes, and Windows 98's MDAC 2.1 has no proxies for them. KEXOLEDB.DLL (oledb/kexoledb.c) has our own for
  IBindResource, ICreateRow, IRow, IRowChange, IRowSchemaChange, IGetSession, IScopedOperations; KEXSETUP registers only those without one.
  Input values travel by cbDataLen (cbMaxLen may be anything), a DBTYPE_IUNKNOWN column as the stream interface callers use it as, and a
  column whose object cannot travel gets DBSTATUS_E_CANTCONVERTVALUE; the others arrive. IID_IRowSchemaChange is 0C733AAE.
- Its picture dialog crashed after a while: kex_sysproc kept addresses of a DLL (SHFOLDER) the program unloaded later. The DLL is now held.
- "Not enough memory" (8007000E) after each new picture: shm_ext.c view_add took the view's size before another process committed the
  section's first pages; VirtualAlloc in the view was refused. The size of a whole view is the section's. (Windows 98 gives a view
  at an offset the AllocationBase view - offset.)
- KEXSETUP rule `?:\*\OFFICE14\*.EXE` = WINXPSP3 (KernelEx takes the first matching wildcard in name order; `?` sorts after `*`, so a rule
  for one program, like `*\OFFICE14\WINWORD.EXE`, wins whoever made it). Without it RICHED20 took ANSI for Unicode in Clip Organizer's "Add clips" window, and
  MSOSYNC.EXE ended in "exception e00000ffH in module CSI.DLL": CSI.DLL raises that itself (RaiseException, tag as argument) when
  GetVersionExW says less than 5.1. Started by Word it inherited Word's version; started alone (by hand, HKCU Run) it was a box each time.
- Word 2010 ended when a clip was inserted: ntreg_ext.c RegQueryValueW - with no buffer the size is output only (NT); the Unicode layer
  used the caller's uninitialised number for a stack buffer.
- .WMF clips became "Error! Not a valid embedded object.": Windows 98's GetMetaFile/CopyMetaFile take 8.3 names and refuse a file open for
  writing. office14_ext.c reads/writes the file itself (KernelEx programs only: gdi32_guard.txt); a bad source leaves the target file alone. CreateMetaFile with a long name: not done.
- GIF clips were black: gdiplus.dll had no GIF decoder where WIC is missing. kx/kxdecode.c gif_decode: first picture, transparency, interlace.
- A clip pasted into Word: "cannot obtain the data for the C link". CF_HDROP with fWide=1; shell32 4.72's DragQueryFile reads the names as
  ANSI. office14_ext.c DragQueryFileA/W read both kinds; ANSI lists and wrong handles still go to the system.
- Outlook 2010's search box did not filter: Outlook cuts the text into words with the IWordBreaker listed under HKLM\SYSTEM\
  CurrentControlSet\Control\ContentIndex\Language\<name> (Locale = the user's language, else 0; WBreakerClass). Windows 2000/XP's Indexing
  Service brings these, Windows 98 has neither: E_FAIL before a folder was asked. KEXWBRK.DLL (wordbrk/kexwbrk.c, from the interface's
  documentation) is a neutral one, with its own table of separators (GetStringTypeW is a stub for programs without KernelEx and calls
  vowel signs punctuation); KEXSETUP registers it as "Neutral" unless there is one. No index: Outlook reads the
  messages itself, so big folders take their time, and `subject:report` found nothing (not examined).
- Outlook's "A program is trying to access..." question had no text: Outlook asks LoadStringW for string 0x1ADB1, and NT uses the low 16
  bits (0xADB1). KernelEx's LoadStringW did not; office14_ext.c kex_LoadStringW passes them on (LoadStringW left data/user32_guard.txt).
- Contact cards came out shifted, with black strips, when the folder was shown again: KernelEx's GetWorldTransform reports the DC's viewport
  origin as a transform, and MSO.DLL adds origin and transform. gdiguard_ext.c now records each transform (swt_call): a DC without one
  answers identity, an offset is added to the DC's own origin, "identity" gives that origin back (before: 0,0). KEXSETUP routes
  GDI32.GetWorldTransform to kexnt like the other two.
- The record of a transform (WXREC) belongs to one DC. Windows 98 gives the next DC the same handle, and not every end of a DC is seen
  (ReleaseDC of the screen DC, a destroyed CS_OWNDC window, CloseEnhMetaFile): wx_live drops a record whose window is another one or whose
  DC has the untouched mapping of a new DC; the functions that hand out a DC, and DestroyWindow, drop it too. Get/Set/OffsetViewportOrgEx
  speak of the program's own origin, without the transform's offset, as on NT (before, a program that moved the origin under a transform
  made it drift further with each round). A CS_CLASSDC window's DC keeps its record when it moves to another window of the class, also when
  the first window is gone. A program's own 1:1 mapping under a scale is no new DC: calls that pass through kexnt refresh the record
  (wx_mapped); SetMapMode goes to kexbases directly, there the unchanged origin tells (a new DC has 0,0).
- Records come in blocks of 64, as many as needed (up to 4096). Slots are taken with one compare-exchange, there is no lock: the search for dead
  DCs asks GetObjectType, which waits for the Win16 lock, and with a lock of ours around it a thread that held the Win16 lock (GetDC of a
  DirectDraw surface) and then needed a record stopped all of Windows. Never call GDI or USER while holding a lock that another thread
  may want while it holds the Win16 lock.
- StartPage (wx_page): a printer whose pages Windows 98 records itself (HP LaserJet) begins each page with an untouched DC; the transform and
  the program's origin are set again, as on NT they stay. PostScript keeps them by itself.
- Many DCs: from about 200 on GDI moves idle DCs to its upper heap (local heap entry flag 0x40; wBlock is then a handle of that heap).
  KernelEx's GetGDIObjectPtr compares wBlock with the local heap's address first and takes a tenth of them for invalid: GetObjectType 0,
  SetWorldTransform error 87. kexbases.dll is not rebuilt, so kexnt asks Windows when GetObjectType says 0, and calls PtVisible before
  KernelEx's SetWorldTransform (that brings the DC back; SetTextColor and SetMapMode with an unchanged value do not).
- DrawTextA/W/ExA/ExW: USER takes the rectangle modulo 65536. For coordinates near a scrolled origin (39910 with the origin at 39900) that is
  right, and they are passed on. A rectangle wider than 16 bits (0x7FFFFFFF as "no limit", .NET's TextRenderer.DrawText at a point) became
  nonsense and nothing was drawn: a copy is cut to what lies around the DC's origin (dt_axis); word break, ellipsis and centring get at
  most 32767, USER's own sums are 16-bit too. DT_CALCRECT is asked at 0,0 and moved to the caller's place, so the size is right anywhere.
- Known limits of the transform: a scale that is not whole or 1/n, and rotation, reach only ExtTextOutW, not shapes, clipping or LPtoDP.
  Probe wxorg.c (compare with Wine), kextest wxorigin, drawtextbig.
- Font enumeration (ef_filter): for a raster font, or a printer's own font, Windows 98 gives the callback only the LOGFONT; KernelEx copied whatever followed as full name
  and style. Mypal asked for the font "\x0Cj" instead of MS Sans Serif, so its menus came up in Tahoma or Times New Roman depending on what lay
  on the stack. Now full name = face name, style empty, as on NT. Probe enumraster.c, kextest enumraster.
- Characters missing in raster fonts (fontinfo_ext.c): MS Sans Serif, System ... claim 0x20-0xFF, but curly quotes, dashes, ellipsis, bullet and
  trade mark hold the picture of the default character, a bar. ScriptGetCMap (now routed: USP10) and GetGlyphIndicesW said "there", so Mypal
  drew bars in its title and menus. A character with the default character's picture is missing (S_FALSE / FFFF); Gecko then takes it from
  another font. The caller's own copy of USP10.DLL is asked (usp_of). What Windows draws itself (taskbar buttons) keeps the bars.
  Probe rasterglyph.c, kextest rasterglyph.
- OneNote's title box has pointed corners with our gdiplus.dll since the spline constant became 1/3; that is right: Microsoft's GDI+ gives
  the same control points and dots for OneNote's four points (compared on Windows 98). The rounder box of build 215 was an error of ours.
- Not solved: MSOSYNC.EXE's main thread can wait without a message loop. Its hidden OLE window (OleMainThreadWndClass, no title) then does not
  answer WM_QUERYENDSESSION: Windows shows a "not responding" box without a title and does not shut down (seen on build 215; with MSOSYNC
  ended it does). On NT this is a message-only window, which a shutdown does not ask. Excel's chart labels after a partial repaint: drawn by none of the traced text calls, not examined.
- KEXSETUP notes under CLSID\{ours}\Made which Interface and ContentIndex keys and values it added; /u removes these and nothing else.
- Known limits: IRow::GetSourceRowset, or a rowset that exists already in a column, does not cross processes (DB_E_NOAGGREGATION: MSDAPS
  wants an aggregate, only a new rowset can become one). kex_sysproc keeps a DLL it was asked for loaded, also a program's own temporary
  copy: DeleteFile on that copy fails until the program ends. After KEXSETUP /u a program that starts with Windows and needs the
  GDIPLUS.DLL we brought shows Windows' "missing GDIPLUS.DLL" box once per start.
- kexdbg: `-bp` works with `-attach`; a label starting with `*` prints the callers.
- kextest: office2010misc. probes/gdipwine.c: GIF.

## Build 217 - printing from Office 2010

- Word 2010: "There is no printer installed"; PowerPoint: ActivePrinter empty, PrintOut 80004005; Excel: unknown printer. Measured with
  probes/prnw.c on build 215: GetDefaultPrinterW error 124; GetPrinterW, GetPrinterDriverW, EnumJobsW error 120 (stubs);
  GetPrinterDataW says success and returns nothing; DC_SIZE is the ANSI DEVMODE's 148. Word and OneNote import Windows XP's
  WINSPOOL ordinals 201-204 (Get/SetDefaultPrinterA/W); on Windows 98 these numbers are StartDocPrinterA/W, StartPagePrinter and
  WaitForPrinterChange. Excel reads HKCU\Software\Microsoft\Windows NT\CurrentVersion\Devices, which Windows 98 does not have (WIN.INI).
- spool_ext.c converts Windows 98's ANSI calls: the list is in the file's header. GetPrinterW level 3 (security) is refused, forms
  (EnumFormsW ...) stay error 120: Windows 98 has neither. kexnt_targets.txt can name an ordinal with "!": a modern program gets our
  function for it, a program built for Windows 9x keeps Windows 98's (gate_ext.c, gen_apitable.py).
- kex_prn_regkeys(): the three NT keys are brought up to date from the spooler whenever a program opens them (token_ext.c).
- Backstage showed "No Printers Installed" in Word: Windows 98's WINSPOOL (7fe41132) has one busy flag per process and refuses a call
  from another thread meanwhile with error 87. Word lists printers on a second thread. Two threads x 300 EnumPrintersW: the second got
  error 87 300 times; SPOOL() repeats such a call while the spooler is busy: 600 of 600 right.
- Limits: the Windows 98 driver for the HP DeskJet 500 has no copies of its own (DC_COPIES 0) and Excel does not ask: one copy.
  PostScript and LaserJet drivers print the number asked for; Word repeats the pages itself.
- kextest [printer calls]. Also used by .NET's System.Printing/System.Drawing.Printing and every XP program with a print dialog of its own.

## Build 217 - charts in PowerPoint 2010 and Word 2010 (NDR arrays of pointers)

- Insert > Chart / Shapes.AddChart failed with 800706E6 (1766, RPC_S_INTERNAL_ERROR). OART.DLL's interfaces to Excel (ChDataSource,
  ChDataSource3, ChDataSourceFactory, ChDataSink; NT 5 NDR) have an array of pointers to arrays of double: FC_BOGUS_ARRAY with
  FC_UP as element. ndr5_ext.c refused the type string there (offset 7AC), KernelEx's in-place patch took over and left the
  6-byte correlation descriptors, and RPCRT4 raised 1766.
- Translated, RPCRT4 4.71 cannot marshal it either: NdrComplexArrayMarshall gives its pointer routine NULL as the place of the id
  (write to 0 at RPCRT4+3025), i.e. it only knows [ref] elements. ndr5_ext.c pa_size/pa_marshal/pa_unmarshal do these arrays in
  the DCE form. They are reached through copies of RPCRT4's three routine tables with another entry 21h; the three pointers in
  RPCRT4's data section are changed only in a process that brings such a type. An RPCRT4 without these tables: refused as before.
- kextest [NDR arrays of pointers]: rows, a NULL row and the encoded form through NdrMesTypeEncode2/Decode2.

## Build 217 - a DLL whose .reloc ends on a page boundary

- One kexnt.dll had a .reloc of exactly 18000h bytes at the end of the image: Windows 98's KERNEL32 (bff8585c) reads the word behind the
  last block when it relocates a DLL, and the program died in LoadLibrary (kextest, which loads a second copy). The same can
  happen to any size of kexnt. reloc_pad.py (Makefile) gives such a file one more page in memory.

## Build 217 - a sound input for test PCs (probe, no product change)

- probes/wavetone: WAVETONE.DRV, a 16-bit wave-in + mixer driver for Windows 98 (GNU as .code16, NE file written by wavetone.py) that
  "records" 8 s of 440 Hz and a 2 s sweep, on the clock. QEMU's SB16 cannot record. Copy to SYSTEM; SYSTEM.INI [drivers] wave1=,
  mixer=mmsystem.dll, mixer1=wavetone.drv; restart. C:\WAVETONE.INI counts samples due / lost. probes/wavein.c records from it.
- OneNote 2010 audio notes with the WMF 9 runtime: DirectShow capture filter -> WM ASF Writer. Recorded .wma files decode to the test
  signal without a gap (27 s, 106 s, 165 s at 440 kbps stereo), are stored whole in the .one file and play back after a restart. These
  runs used the last test build before 215; recording (71 s), reopening and playback were repeated on the released build 215.
- OneNote refuses ("cannot record audio") a wave device whose mixer has no recording line: the capture filter then has no input pin,
  and ONMAIN.DLL drops a filter without one. Its options page lists codecs without the ones that have no formats (Windows Media Audio 9
  Lossless), but uses the list position as the codec number: "Windows Media Audio 9" gets Lossless's empty format list, and
  the recording falls back to 4 kbps voice. OneNote's own arithmetic, not Windows 98's. The options page then shows "Windows Media
  Audio 9 Voice" again although 4 kbps stays in use; pressing OK there once stores the shown codec (tried once).

## Build 217 - servers that do not answer (SharePoint Workspace 2010 closes slowly)

- Symptom: GROOVE.EXE "is not responding" for up to 45 s when Windows is shut down. Its window thread waits for a critical section whose
  owner, a worker, is inside WININET: in gethostbyname (no DNS server answers) or in a blocking connect (the server's address does not
  answer). Proven with probe wintime.c (WM_NULL with a time limit, kexnt thread dump, owner of the critical section). The program does not cancel
  the call (closesocket / InternetCloseHandle from another thread would end it at once: conntime.c cases 4 and 5), so it lasts as long as Windows
  tries. Closing in the middle of one still takes up to 17-22 s (lookup) or 21 s (connect).
- sock_ext.c kex_connect / kex_WSAConnect: a blocking connect without an answer ends after 21 s instead of Windows 98's 45 s. 21 s is what
  Windows XP is documented to need (3 SYNs, TcpMaxConnectRetransmissions 2); not measured on XP. The call stays Windows' own blocking connect; a
  thread of kexnt, there only while connects run, removes the unanswered attempt (state SYN_SENT) from Windows' TCP table with SetTcpEntry
  (DELETE_TCB). connect returns WSAETIMEDOUT and the socket can be connected again, as after Windows' own time-out (probe tcbdel.c). Entries of
  sockets that kexnt sees closed are dropped before the number can be given out again. Not affected: non-blocking connects, 127.x.x.x, more than
  64 connects at a time (the rest keep 45 s), PCs where MSTCP\MaxConnectRetries is set.
  The last connect to end also ends that thread and waits for it (200 ms at most, for a connect inside DllMain). Left alone it slept out its
  21 s, and a program whose main thread leaves with ExitThread stayed that long and got exit code 0 (kextest blkconnect checks that no thread is left).
  getsockopt(SO_ERROR) after such a connect says WSAETIMEDOUT, as after Windows' own time-out (Windows notes 10053). Datagram sockets never
  start the thread.
  Do not do this with a non-blocking connect + select on the program's socket: the attempt goes on inside Windows (next connect: WSAEINVAL),
  and switching back to blocking can hit another socket that got the number after a closesocket in another thread. Both were seen.
- WS2_32 connect is routed now; WSOCK32 and WININET get it through GetProcAddress, so WININET's synchronous requests (which ignore
  INTERNET_OPTION_CONNECT_TIMEOUT) are covered.
- ws_ext.c: a name without any answer costs 17 s in Windows 98 (1.5 + 2.5 + 4.5 + 8.5) plus 4-5 s for kexnt's own lookup, and did so again at every
  lookup. Now it is remembered as failed for 30 s, per name and process (XP: NetFailureCacheTime, documented, not measured). Only when Windows took
  10 s or more AND kexnt's own query was sent and nothing at all came back; a "no such name" or "server failure" is a reply and is not remembered,
  and a name only kexnt's query finds is still found. Limit: the name keeps failing for up to 30 s after the network is back.
- Probes conntime.c, dnstime.c (4.0 build = Windows 98's own times), tcbdel.c, connlim.c, wintime.c; kextest blkconnect.

## Build 217 - gdiplus.dll: pen lines where Microsoft's GDI+ draws them (PowerPoint 2010 frames)

- PowerPoint 2010's leftover frame edges (title clicked and left, typed in, moved, resized): not GDI, but our gdiplus.dll (Wine's).
  PowerPoint sets PixelOffsetModeHalf and draws the frames as one pixel GDI+ pens; it invalidates the pixels Microsoft's GDI+
  covers. Wine stores the mode and ignores it for lines, so the right / bottom lines came out one pixel outside the invalidated
  rectangle (drawn at x 287, invalidated [41,287)). third_party/wine-gdiplus/src/graphics.c pixel_offset, round_line (one pixel
  lines), round_pen_points (lines through GDI). Rule measured on Microsoft's GDI+ 1.1 with
  probes/gdipline.c; run it with both DLLs and compare. Battery of 64 states: 47 with leftovers before, 0 after (one stray
  pixel of a sizing handle in one session, with both DLLs).
- gdiplus.dll, all other pens (probes/gdippen.c, 5856 cases against Microsoft's GDI+ 5.2.6001):
  - wider than one pixel: draw_wide_path / fill_pen_outline scan-convert the widened outline (pixel centre inside, left/top edge
    included), for bitmaps and display DCs alike. Before, bitmaps went through whole-number
    GDI paths, and DCs through GDI pens, which Windows 98 gives round ends and joins and no dashes outside a path.
  - "one pixel" is Microsoft's: up to 1.5 pixels wide, or at most one pixel in the narrower direction of a scaled pen.
  - one pixel lines in a DC: round_open_ends sets the first and last pixel of open lines (ends included; GDI omits the last one).
  - caps lie on the line's grid; round / square / triangle caps show only on wide pens, as with Microsoft's.
  - GdipWidenPath: a miter join beyond the limit is cut off square at the limit (Wine left the whole corner out).
  - the outline is made at device scale (draw_wide_path: power-of-two scale, then the rest of the transform), so a pen narrower than
    one world unit (inches, millimetres, ScaleTransform) keeps its width; GdipWidenPath itself has a least width of one unit.
  - no unbounded loops (probes/gdipbad.c: 35 cases, each in its own process with a time limit). Causes found: equal neighbouring points
    gave a zero-length segment, 0/0 = NaN, and flatten_bezier divided NaN curves for ever (PowerPoint, freeform with round caps);
    float coordinates too far apart to ever pass the flatness test; dashes shorter than the float step of the position; and in
    metafile.c the pen's dash array was not read, so Word got a "custom" dash style with no entries and never left the loop
    (dashed line with an arrowhead pasted from PowerPoint as an enhanced metafile). Curves: depth limit; equal points: left out;
    dashes: only those in the visible part, at most 200000 entries, else solid.
  - filled custom caps wind against the line as Microsoft's do; PowerPoint's arrows had white holes where line and head overlap.
  - speed: on Windows 98 ExtCreateRegion and PatBlt cost 15 microseconds per rectangle, a line in a PolyPolyline 0.7. Solid pens
    use PolyPolyline (fill_pen_rects_gdi). 300 ellipses 180 x 150, pen 3: regions 1148 ms, now 231, GDI pens 218, Microsoft's 11.
  - why DCs keep the outline although GDI pens are simpler: GDI pens give wrong caps, joins, dashes and widths there (that ellipse:
    553 pixels differ from Microsoft's, with the outline 38), at no gain in speed now. If the outline fails, the GDI pen draws.
- gdiplus.dll saves BMP, PNG, TIFF and JPEG without WIC (kx/kxencode.c); PowerPoint's slides as JPEG / TIFF had 0 bytes.
  With the WIC of .NET 3.0, PNG failed on the option FilterOption, which that version lacks (.NET Image.Save, too).
- gdiplus.dll and files: with WIC installed nothing loaded from a file name (SHCreateStreamOnFile's stream has no Stat), so inserted
  GIF and TIFF pictures were red crosses in PowerPoint 2010; kx/kxstream.c. TIFF / GIF without WIC: kx/kxtiff.c.
- Excel 2010 Chart.Export "GIF": 80010105, an empty file, then a damaged Excel. GFX.DLL throws when GdipInitializePalette fails
  (optimal palette, needed WIC); then GdipBitmapConvertFormat and the GIF encoder were missing. "TIF" stays 80004005: Office
  registers export filters only for GIF, JPEG and PNG, Excel never reaches GDI+.
- WMF from PowerPoint 2010: GdipEmfToWmfBits was a stub. The file it gets has EMF+ records plus GDI records after GetDC (the text);
  metafile_as_gdi plays it into GDI records, metafile_as_picture when beyond_gdi (alpha, gradients, pictures). GetWinMetaFileBits of
  Windows 98 puts 260 stray bytes before 24-bit pixels, so that WMF is written record by record.
- GetGlyphOutlineW (gdiguard_ext.c outline_by_glyph): KernelEx asks USP10's ScriptGetCMap for the glyph; the USP10 of Office 2010 needs
  GDI32's GdiRealizationInfo (XP) and refuses every DC. PowerPoint draws text of 24 points and more by outlines when it saves a
  slide as a picture: 80004005 and 0 bytes. Only after a failure: glyph from the font's cmap, then GetGlyphOutlineA. GetGlyphIndicesW
  has the same root and is not changed. probes/glyphout.c.
- GetKerningPairs (gdiguard_ext.c kern_big): Windows 98 reads the number of pairs as a signed word. With 32768 or more (Office 2010's Cambria
  Italic, Cambria Bold Italic, Constantia) GDI32 reads behind the font file, faults, and marks the font bad for all programs until the
  next start. The next text call gets a NULL font: characters 0 wide (PowerPoint: slide not saved, 80004005), or a fault in
  GetTextExtentPoint32W with the Win16 lock held; Office then starts its error report, CreateProcess needs that lock, and all of Windows
  stands still. Such fonts are answered from their own kern table; all others go to Windows. Checked against Windows with the same code
  switched on for 13 fonts: same pairs and amounts (Windows lacks 8E / 9E of 1252); +-1 when lfWidth is set. probes/kernpair.c.
  Two more calls lose the font the same way: GetKerningPairs(dc, n, NULL) with n not 0, for every font with pairs (passed on as 0, NULL);
  GetCharacterPlacement with GCP_USEKERNING, for the big fonts (place_big: asked without kerning, the amounts added). Checked for 7 fonts
  with the code switched on: same as Windows, which misses the third pair of "VAVA" and, in W, reads the character behind the text.
  With GCP_JUSTIFY big fonts stay without kerning. A native program that makes one of these calls cannot be helped: the font is then
  lost for all programs until the next start.
- PowerPoint 2010 could not save .ppt with 8 or more slides or a bigger picture (80030001, no file). For larger files it asks
  StgCreateStorageEx for STGM_SIMPLE. Windows 98's simple files answer Stat and DestroyElement with 80030001 and report the 0x1000 bytes that
  were set aside as a stream's size, so Office's writer reads zeros and gives up. stgex_ext.c refuses STGM_SIMPLE (STG_E_INVALIDFLAG);
  PowerPoint then makes a normal file itself.
  Limit: NT accepts STGM_SIMPLE; here a program that does not ask again without it gets no file (none is known; before, Stat failed there).
  StgCreateDocfile is Windows' own and still accepts it.
- Not ours: PowerPoint 2007 (12.0.4518, no service pack) draws Arial text of a reopened .ppt in Calibri; same with builds 213 and 215. It
  draws text whose font is number 1 of the file's font table in the theme's body font, whatever font that is (edited copies: Verdana there
  becomes Calibri too, Arial as number 2 is right, Arial as number 0 with Calibri as number 1 is right). New presentations get Calibri as 0
  and Arial as 1. GDI is only asked for "Calibri" (GdiCallTrace); the file and the object model say Arial. PowerPoint 2010 writes the same
  order and draws both files right; .pptx is not affected. Not compared with PowerPoint 2007 on Windows XP.
- Not ours: Windows 98 (not the Far East editions) cannot use font collections, so Cambria's upright face (CAMBRIA.TTC) is missing and
  "Cambria" is drawn with the italic file.
- gdiplus.dll reads BMP files itself (kx/kxdecode.c bmp_decode, probes/gdipbmp.c). LoadImage of Windows 98, used before, ended the
  program at files that store their rows from the top down (a normal kind of BMP) and at damaged headers, and refused color masks.
- gdiplus.dll with damaged files (probes/gdipcut.c, gdipstate.c): metafile records are checked against their size, regions and paths for missing
  parts and depth, pictures for sizes that overflow. JPEG goes to OLEAUT32's decoder only after jpeg_sane has checked markers, Huffman
  tables, frame and scans: the decoder never comes back from a wrong one. TIFF strips: total work bounded. A GIF cut short: the missing
  rows are transparent, or palette entry 0 (Microsoft's). GDI state lives on between the GetDC sections of a metafile, without SaveDC:
  EnumEnhMetaFile of Windows 98 has a SaveDC level of its own on the same DC.
- Not ours: Windows 98's GDI draws every pen of ExtCreatePen solid, whatever its style (probes/pendash.c), so Word prints a dashed line
  of a pasted EMF solid. It would take dashes for all of GDI's line functions and its EMF playback.
- gdiplus.dll and damaged metafiles (probes/gdipmeta.c): an EMF record with a size of 0, 1 or 2 wrapped around in "size - 8", the heap was
  overwritten and Windows' enumeration went on in the middle of a record. As Microsoft's now: a wrong size ends the drawing (status 1),
  what came before is there; a record of an unknown kind is passed over. A WMF record of size 0 freezes all of Windows in PlayMetaFile, in
  native programs, too (not ours, not changed), and Microsoft's DLL hangs there. The player also uses a function's number as an index without
  a check: with 0xFFFF a file of 110 bytes, played by a native program, leaves Windows unable to start any program. So gdiplus.dll hands on only
  records it has checked: lengths, functions, counts, pictures, object numbers (kx/kxwmf.c). Files in order stay the same byte for byte.
  Pictures and texts with small faults are repaired, not left out: missing points become zeros, RLE runs are cut at the edge and get an end
  mark, a palette too long is cut, a text without all its widths is drawn without them. SetDIBitsToDevice with a band (fewer rows than the
  bitmap has; Windows records only these) becomes StretchDIBits of the band: Windows 98 made black rows of the rest, one band over the other.
  With the y axis upwards it keeps the black rows. A stream that cannot seek from its end is read as long as the header says.
- Open: a WMF with the y axis upwards and more than one StretchDIBits draws nothing in our gdiplus.dll (Windows' own player draws it), and a
  WMF is enlarged to what it draws instead of its placeable frame. Both are older than these changes.
- gdiplus.dll, pictures: BMP files whose last bytes are missing load, the missing points are black. JPEG with four inks: OLEAUT32's decoder
  makes black or red of it; own decoder kx/kxjpeg4.c, colors within 5 of Microsoft's. A bitmap can be drawn into plain EMF (metafile.c
  emf_draw_bitmap, probes/gdiprec.c), Office's picture converter needs it.
- Open: PowerPoint and Word 2010 leave a BMP that is a few bytes short out of .ppt and .doc (.pptx and .xls keep it). Their converter
  (FLTLDR.EXE) now runs to its end; what Office misses then is not known, and Office does not start with Microsoft's GDI+ here to compare.
- gdiplus.dll had DllCharacteristics 0x140 (ASLR / NX, the linker's default); built without now, like the others.
- kx_PolyDraw: CloseFigure works only inside a path; a GDI+ rectangle or polygon drawn straight into a DC lacked its last side.
- GdiCallTrace also logs the fonts asked for, the enumerations and the faces found (face, height, weight, charset | pitch << 8 | quality << 16).
- GdiCallTrace also logs CreateRectRgnIndirect's rectangle. %WINDIR%\GDIPDBG.TXT shows each thin path's offset / smoothing mode.
- Not ours: after maximizing, the slide's bottom border is white until the next full repaint. PowerPoint fills the page to
  y = 234.82 over the border row and then repaints only [16,234); Microsoft's GDI+ would cover that row to 82 %.

## Build 217 - Outlook 2010 junk filter, people pane, Exchange set-up; OneNote 2010 ink

- dataload_ext.c (called from loader_ext.c, ntfacade_ext.c): a program's own data container loaded with LOAD_LIBRARY_AS_DATAFILE is read into
  private memory. Outlook's junk filter unprotects and rewrites a part of OUTLFLTR.DAT; Windows 98's view is shared by all processes, so the
  filter ended with 0x800701E7 and every junk mail stayed in the Inbox.
- res_ext.c res_dib(), kex_res_load_image: LoadImage(IMAGE_BITMAP) and LoadBitmap from a data-only module returned NULL. The people pane
  (SOCIALCONNECTOR.DLL) measured its header button from that and drew a row 21700 pixels wide, without icons.
- gdiguard_ext.c rgn_note() / rgn_keep(): Windows 98 moves a window's region together with the client origin when WM_NCCALCSIZE changes
  it; NT keeps it relative to the window. Outlook's mail window showed 23 pixels of desktop at its lower edge. Probe rgnshift.c.
- gdiguard_ext.c AnimateWindow: when Windows 98 returns 0 (AW_BLEND | AW_HIDE) the window is shown or hidden without the animation;
  SharePoint Workspace's balloon could not be closed.
- shm_ext.c: the first view of a SEC_RESERVE section that shares a 64 KB window with another view is handed out as it is; it has no
  committed page to alias. 8 of 12 maps failed in the probe rsvview.c; Outlook now and then said "Cannot start Microsoft Outlook" (its MAPI heap).
- comsync_ext.c CoWaitForMultipleHandles: own wait. KernelEx 4.5.2 dispatches every message of the waiting apartment thread; NT only COM's own
  calls, sent messages, painting and DDE. OneNote waits for the ink engine while it places the mini toolbar after a lasso selection; a toolbar
  timer ran inside the wait and closed the toolbar (access violation, MSO.DLL+51aec5, about every fifth selection). WM_QUIT is
  kept aside during the wait and posted again at its end, so COM calls are still served; up to build 215 they were not. Probe cowait.c.
- bigheap_ext.c CoTaskMemFree: a block of up to 128 bytes that a DLL frees during its own DLL_PROCESS_DETACH is held until the detach is over.
  IACOM2.DLL runs the destructors of its globals twice when it is unloaded; the second Release changed the back link Windows 98 keeps at +4
  of a freed block, and OneNote crashed when it was closed after drawing ink. Found with a gdb trace of every Release during the unload.
  The detach is recognised by KERNEL32's call of the entry point on the stack (detach_frame) and is over when KERNEL32's exception frame of
  that call is unlinked (asked after FreeLibrary and at the next free). No limit on the number: OneNote held 13801 blocks with a page of
  ink in view, and still crashed in 2 of 4 closes with a limit of 8192. Not for all frees: a held block still counts as allocated, so a
  pointer freed twice in a row, which Windows 98 refuses, would give away somebody else's block later. kexnt's own free and realloc
  functions refuse a held block; IMalloc::Free cannot be asked, so size and contents are compared before it is given back.
  Probe latefree.c.
- net_ext.c: GetIfTable / GetIfEntry give dwOperStatus in NT's numbers to every program kexnt runs as modern (Windows 2000 and XP use them too; "Network Connection Not Available" in
  the account wizard); GetBestInterfaceEx through GetBestInterface ("no default gateway" before an Exchange connection).
- stubs dnsapi.dll (SRV questions are really asked), ntdsapi.dll (DsMakeSpn), credui.dll (a password dialog), more of mprapi, activeds, rasdlg: Outlook's
  Autodiscover and the Exchange provider import them.
- sspi_ext.c: the ANSI function table says version 1 like Windows 98's own (RPCRT4 takes no other), and the Unicode calls reach Windows 98's NTLM through its ANSI ones. With version 2
  every authenticated RPC binding failed with 1747.
- rpc_ext.c: authentication on a local (ncalrpc) binding is set to none, because Windows 98 with NTLM asks the server for its name first and can
  wait without end; Negotiate on a network binding becomes NTLM.
- rpcasync_ext.c: asynchronous calls (NdrAsyncClientCall, RpcAsync*) with event, APC, completion port, callback or window message. The caller only
  marshals into a buffer of ours; connecting, binding, sending and copying the reply happen in worker threads, so a binding handle never blocks the
  caller and an answered call holds no connection. The workers use a binding of our own per program handle (SHADOW), made from
  the string binding, the object UUID, the time-out and a copy of what RpcBindingSetAuthInfo* was given, and made again when one of them
  changes; the program may change, reset or free its handle at any time and nothing waits. Its string carries a network option of ours (",kexnt=N", ignored
  by TCP, never on the wire): RPCRT4 keeps connections and the server's context handles per string (measured), so a cancelled call never closes a
  connection the program's own context handles need, and each set of credentials has its own connections. Price: a second connection for programs that
  mix synchronous and asynchronous calls. Identities of unknown kinds (not NTLM/Negotiate/Kerberos): the program's handle is used, the buffer is taken
  in the caller's thread, which can block while a connection is opened; the same for a synchronous context handle opened with an identity of the program's. Only starts are limited (32 younger than
  250 ms); calls the server holds back do not count: one thread each, at most 256. Calls on one binding are sent in order: after the answer
  to the one before, or 15 ms after it was sent. One claim decides between the reply and RpcAsyncCancelCall; the worker never reads the
  program's RPC_ASYNC_STATE after the start. A cancelled TCP call loses its connection at once (blocking hook + WSACancelBlockingCall, documented
  Winsock 1.1; Windows 98's RpcCancelThread always answers 1764). Calls that take or give context handles have an association of their own;
  there the newest cancelled call keeps its connection (at most 120 s) as long as no other call holds one, because the server drops
  the context handles with the last connection (error 6). A cancelled
  LOCAL (ncalrpc) call cannot be ended: its thread stays until the server answers; with 256 such threads new
  calls end with 1721. A local end point without a server costs 6 s the first time (Windows 98 looks 15 times), 1.5 s after that; a server started
  meanwhile is used at once. A fault 0xC0000005 of the server is reported as 998, as for synchronous calls.
  Outlook's "Check Name" with a server that takes the connection and never answers still stands for about 200 s: Outlook makes four attempts of its
  own (at 0, 40, 92 and 142 s) and waits for each itself; it does not cancel them.
  Probes ndrasync.c / .idl, sspiw.c.
  Windows 98's RPCRT4 raises some errors where NT returns them (6 for a local end point whose server was killed while clients were connected and
  whose name is still taken, server start 1740): the workers catch codes below 0x10000 (rpc_guarded) and deliver them as the call's status.
  Known limits: a call whose user differs from the one before needs a login and a connection of its own, about 0.4 s when the user changes each time.
  After hundreds of logins cancelled in quick succession calls can end with 1722.
  When Windows cannot make threads any more, calls end with 1721. A program that serves RPC itself can then crash inside RPCRT4 when it ends (list of
  its DllMain, 7fb9a83b); a plain Windows 98 program without kexnt does the same. Limit and cause: probes/sysroom.c.
- svcthread_ext.c: kexnt's own threads (LAA sweeper, hang/crash watchers, RPC, pipe, socket and job workers) no longer keep a program alive.
  kex_service_thread() registers them; when the program's last thread has left (DLL_THREAD_DETACH, or TerminateThread, which is routed for this),
  and no asynchronous RPC call is unfinished (kex_svc_hold) and no callback runs (kex_svc_busy), the process ends with that thread's
  code. NOT covered: the thread pools (tpwork, w10, wait_ext) and threads of Windows' own DLLs; they keep a process alive as before. Test:
  probes/lastthr.c.
- winhttp.c: when WinHttpSendRequest is called again on a handle that has had a response (after 401, say), a request header line that is there
  already is not added a second time. Response headers are not touched.
- richtext_ext.c: RichEdit20W (and classes made from it, Office's RichEdit20WPT) on Windows 98 wants UTF-16 whatever function is used; WM_SETTEXT, WM_GETTEXT, WM_GETTEXTLENGTH and EM_REPLACESEL (and
  the functions built on them) from modules made for NT 5+ go through EM_SETTEXTEX / EM_GETTEXTEX, not for RTF.
  The conversion happens where the message reaches the control: directly, or in CallWindowProcA/W when a procedure of the program hands it on (what
  SetWindowLongW and GetClassInfoW return for the control is a KernelEx thunk that converts to ANSI, wrong for this control). So such procedures see
  every message. Limits: comctl32's SetWindowSubclass chain calls the control through its own imports; it counts as the control and its procedures
  do not see these messages. A procedure that calls the old one directly, without CallWindowProc, gets what it always got. Characters ANSI cannot
  hold are lost behind an ANSI procedure (as on NT) and when another thread sets the text of a control with a Unicode procedure in front.
  Outlook's "Microsoft Exchange" page showed
  garbage instead of server and mailbox name. Probes richtext.c, richsub.c.
- gate_ext.c newer_cpl(): RUNDLL32 follows the NT rules when it opens a .cpl made for NT (Outlook's Mail applet MLCFG32.CPL).
- Looked at, not fixable here: the lists of the people pane need Windows Search 4 (Search.CollatorDSO.1); Outlook Anywhere needs a newer RPCRT4 (Outlook hides it),
  so Exchange 2013 and later cannot work; OneNote's "Ink to Text" has no handwriting recognizer: Office brings none (InkRecognizers.Count = 0,
  no recognizer in the package's File table), Windows XP Tablet Edition / Vista supply it. OneNote 2010 has no contextual spelling option.
- kextest office2010net.

## Build 217 - Office 2010: "a problem with this file", Protected View

**97-2003 files reported as damaged** ("Word has detected a problem with this file. Opening it may be dangerous.", Excel the same,
PowerPoint could not save .ppt). The files are good. Office File Validation (GKWord/GKExcel/GKPowerPoint.dll) opens the file itself with
StgOpenStorageEx(STGM_PRIORITY, STGFMT_DOCFILE); Windows 98's OLE32 exports StgOpenStorageEx and StgCreateStorageEx, but both only
answer 800300FE (probes/stgex.c). stgex_ext.c lets Windows answer first and does the compound-file cases with StgOpenStorage and
StgCreateDocfile. A new file asked for with 4096-byte sectors gets 512-byte ones, the only size Windows 98 makes. The validation itself is not touched: really damaged files are still reported.

**Protected View** (files from the Internet cache, mail attachments): Office starts a second, sandboxed copy of itself and shows
its window. Five separate causes, each hidden behind the one before:
1. MSO.DLL read the token's default DACL, which was NULL, and crashed. secsid_ext.c / token_ext.c: TokenDefaultDacl has one (the
   user and SYSTEM, GENERIC_ALL), as on NT; one set to NULL is read back as NULL (real tokens, SandboxEnforce=1).
2. CreateEnvironmentBlock was a stub that failed. userenv/userenv_ng.c makes the block (Unicode, sorted; the process' environment plus
   the variables NT always has) and DestroyEnvironmentBlock frees it.
3. IPreviewHandler could not go from process to process (80040155). Office's package registers its own proxy (OPHPROXY.DLL) only where
   "VersionNT < 600", and Windows Installer has no VersionNT on Windows 98. msicompat_ext.c (ink_conditions) lets that component
   in for new installations; KEXSETUP (office_preview) adds the same registry values where Office is installed already (the component
   is not transitive, so a repair would not look at the condition again).
4. SetWindowLong on another process' window does nothing on Windows 98 and returns 0 (probes/xwnd.c); Office took that as "not enough
   memory or disk space". xwnd_ext.c: the owner makes the change, asked by a registered message that ends in kexnt's
   DefWindowProc. Tried first and measured not to work on Windows 98: AttachThreadInput, 16-bit SetWindowLong, a WH_CALLWNDPROC hook
   on the owner's thread (not called for messages from another process).
   - Only GWL_STYLE and GWL_EXSTYLE; every other index keeps Windows 98's answer. Office makes one such call per file, GWL_STYLE.
   - No lock: 64 request slots in a shared section, each claimed and given back by compare-and-exchange, with a generation number that the
     message carries. Nested, mutual and parallel calls have a slot each; a late owner finds its request withdrawn and changes nothing.
   - The caller waits at most 3 s (SMTO_ABORTIFHUNG) and serves messages sent to it meanwhile.
     Measured in Protected View: Word and Excel 2-5 ms, PowerPoint about 60 ms (KVM); PowerPoint up to 450 ms under plain emulation, and about
     1.4 s with KVM given 4 % of the processor time (194 ms on the guest's clock, which then ran at 1/7 speed).
   - A process is asked only if the gate counts it as modern and kexnt's DefWindowProc has run in it (a named event says so);
     kexnt.dll being loaded means nothing, Windows 98's own programs have it too.
   - SandboxEnforce=1: a caller of lower integrity than the owner gets ERROR_ACCESS_DENIED (token_ext.c kex_tok_window_ok), checked in
     the caller and in the owner. Not covered: code that writes the shared section itself instead of calling SetWindowLong; it could
     also send the window any message, which kexnt does not filter by integrity.
   - Limits: the window procedure must pass unknown messages on; an owner that is in the middle of the change when the time is up
     finishes it although the caller was told 0.
5. Only Excel: SetParent(w, HWND_MESSAGE) on a window that is message-only already. kexnt made it SetParent(w, NULL), and Windows 98
   ACTIVATES a hidden top-level window there (probes/setparent.c): Excel got a WM_ACTIVATE in the middle of making its
   Protected View window and crashed (EXCEL.EXE+12392a). gdiguard_ext.c: such a window stays as it is.

**Outlook attachments** neither opened ("The operation failed", or "Cannot create file ... check your permissions for the folder") nor
previewed. Outlook makes its folder Temporary Internet Files\Content.Outlook\XXXXXXXX with SHELL32 ordinal 165, SHCreateDirectory: a
Unicode path on NT, an ANSI path on Windows 98, which answers 0 = done to a Unicode one and makes nothing (probes/shcrdir.c).
assoc_ext.c kex_SHCreateDirectory converts a Unicode path; ANSI callers (Windows 98's own shell DLLs) are passed on unchanged.
A path counts as Unicode when it starts with a drive or \\ in Unicode (the function is documented for full paths), so a one-letter ANSI name
stays one.

kextest: stgex, envblock, xwnd, shcrdir, and the default DACL in the sandbox token test. xwnd covers nested and mutual
calls, a hanging owner, a full table and its recovery, a Windows 98 program as the owner, and a caller of low integrity.

## Build 215 - Office 2010 with .NET 3.5, InfoPath, title bars, table limits

- Setup errors 1304 / 2350 / 1334 (reported by a user with .NET 3.5 and 4.0; reproduced with 3.5 alone). Windows Installer opens every
  .NET assembly of a package through IAssemblyCacheItem and commits them all at the end; fusion maps each file as SEC_IMAGE once
  its stream is committed, two views each. imgsec_ext.c held 64 mappings / 128 views; the 65th got Windows 98's flat view, fusion
  refused it and MSI reported "Error writing to file" for whichever assembly came 65th. Found with KexNG\FileTrace (a gdb breakpoint in
  that thread killed it). Lists now. Audit of the other tables: climg, dirhandle, sharedel, authsha2, aes, WinTrust states, ndr5, tpwork,
  IFileOperation had the same fault. kextest imgmany, manyobj; probe gacwrite.c.
- After setup, Excel / PowerPoint / OneNote / Publisher stopped: loader_ext.c gdiplus_pick gave MSO.DLL the GDI+ 1.0 of the .NET 2.0
  folder. MSO delay-loads GDI+ 1.1 names; such a module keeps KernelEx-NG's gdiplus.dll (wants_gdiplus11).
- stubs msctf.dll: Office 2010 registers text services (CTF\TIP), so WPF calls TF_CreateThreadMgr; the missing DLL was an unhandled
  exception, an error result is not.
- msicompat_ext.c source_back(): a product installed through a converted copy is registered under <name>_kx98.msi; when its folder was
  refreshed, the copy is made again before a configure / repair / patch call.
- Hang at program start (also in released builds; about one start in 100 with ngen, .NET 4.0 setup). Windows 98 does
  ReadProcessMemory of another process as a kernel callback on one of that process's own threads. procspawn_ext.c read the "MZ" of
  each new child at its image base; when the child was just paging in that page, the callback faulted on the same page, waited for the
  "page-in running" bit, and the thread that had to clear it lay under the callback. Unkillable, blocks the shutdown. The base now
  comes from the EXE file alone. Proven from outside the VM: THCB -> ring-0 stack of the child (page fault handler twice, VWIN32's
  copy routine c02a1f0f between them) and of the parent (request: child's THCB, address 10000000h, 2 bytes). Rule: never read another
  process's memory from kexnt while it starts.
- fade_ext.c: whole-desktop freeze at the first AnimateWindow(AW_BLEND) of a process (Groove's notification balloon, about one start
  in ten). USER.EXE holds the Win16 lock (0001b3a4 here) and calls up into USER32, which does LoadLibrary("MSIMG32.DLL") for
  AlphaBlend the first time = loader lock (PDB+60h); a thread in a DllMain holds that one and wants the Win16 lock. kexnt fades a 16x16
  off-screen window of its own before the first fade, inside _EnterSysLevel(PDB+60h) (KERNEL32 ordinals 97/98), the order every DllMain
  has. The window must really draw on WM_PRINT, else AnimateWindow stops with error 87 before it needs AlphaBlend. Probe fadelock.c
  froze the PC every time without it. Tools that read this from a frozen VM: private harness tools/w98*.py.
- SharePoint Workspace 2010 (GROOVE.EXE), three causes: (1) LockFileEx at 7FFFFFFF:FFFFFFFC (a marker, no data there): Windows 98
  refuses offsets of 4 GB and more with error 87; lockfile_ext.c fold() maps them to F0000000h | low 28 bits. (2) OLEAUT32 of Windows
  98 answers DISP_E_BADVARTYPE for VT_I8 / VT_UI8, even in VariantClear: variant_ext.c asks Windows first and handles those two on
  refusal, conversions through DECIMAL. (3) SafeArrayCreateVector does not store the element type, so SafeArrayGetVartype fails:
  made through SafeArrayCreate. Probes lockhigh.c, vari8.c, savt.c; kextest variant64. "Creating account" waits for a server that no
  longer exists (port 443) until it times out, then goes on.
- InfoPath 2010: SHGetPropertyStoreForWindow returned E_NOTIMPL, a fatal start-up error there (InfoPath.exe 3004ff03; on XP the export is
  missing and the step is skipped). office14_ext.c has a real per-window store. The other functions of that file came from comparing the
  imports of all 372 Office 2010 modules with what is provided.
- SHCreateFileExtractIconW is a real object: without the icon OneNote left a recording at the page's corner.
- Title bars drawn by the program (gdiguard_ext.c, owns_caption: the client area reaches into the caption row). Windows 98 paints its
  own caption there (a) for DefWindowProc(WM_NCACTIVATE, -1), (b) whenever it brings the system menu up to date (USER 7:af18:
  EnableMenuItem repaints the buttons): resize cursor (WM_SETCURSOR), button down on the border (WM_NCLBUTTONDOWN), GetSystemMenu,
  EnableMenuItem; also through DefFrameProc (PowerPoint is an MDI program). Found with a breakpoint on the 16-bit caption painter
  (USER 6:3998).
- Scaled text: KernelEx's SetWorldTransform keeps whole and 1/n scales only (0.64 became 1). The exact matrix is remembered per DC
  and SaveDC level, and ExtTextOutW is drawn in device space. Probe wxscale.c.
- Not done on purpose: Office's own OGL.DLL (component condition "VersionNT < 600") - with it OneNote's page is not cleared.
- Open: PowerPoint's leftover frame edges; the invalidated region ends one column before the drawn right edge ([41,287) against
  x = 287). PathToRegion equals NT's (probe pathrgn.c). Cause and fix: Build 217.

## Build 214 - RpcImpersonateClient with SandboxEnforce=1 (Office 2007 setup 0x800703F0)

- rpc_ext.c: with KexNG\SandboxEnforce=1 OpenThreadToken answers from token_ext.c's thread tokens, which the build-187 mark
  of an RPC impersonation (nttoken_ext.c g_imp_tid) did not reach: ERROR_NO_TOKEN. Office 2007's OSE.EXE (RpcImpersonate-
  Client, OpenThreadToken, DuplicateToken) then failed the first download package and setup ended with 30029. The thread
  now impersonates the server's own token, as kex_CoImpersonateClient already did (Windows 98 has one user, and its RPC
  cannot name the calling process); RpcRevertToSelf(Ex) gives it back only on a thread that call marked. With the switch
  off nothing changes.
- token_ext.c: the shared token table had 48 token slots for the whole system. OSE keeps its caller's token per download
  (about four per package): after 12 packages impersonation failed -> "Download error 0x80070005", "Setup cannot find
  ...Proof.xml". Now 512 tokens, 512 threads, 1024 handles (layout 7); a full table is noted in the crash log.
- Reproduced on b212 with SandboxEnforce=1 (30029, 0x800703F0); fixed build on a fresh Windows 98 SE with the switch on:
  Office 2007 installs from its disc, 19 packages cached without an error. kextest 866/0 with the switch on and off.

## Build 214 - AES keys in CryptoAPI (Office 2010 "cannot verify the license")

- With a valid license every Office 2010 program authenticates its licensing service (MSO.DLL): CryptAcquireContext(type 24,
  VERIFYCONTEXT), CryptGenKey(CALG_AES_256, EXPORTABLE), CryptImportKey(service's RSA key), CryptExportKey(SIMPLEBLOB),
  SLSetAuthenticationData; the answer is checked with CryptCreateHash(CALG_HMAC, AES key) + HMAC_INFO SHA-1. The type 1
  provider that stands in for type 24 since build 138 has no AES (any IE): NTE_BAD_ALGID -> alert "cannot verify the
  license for this product". Builds 210-213 have it; it went unseen because the test copy's license was no longer valid
  (0xC004FE00), and then Office shows the Activation Wizard instead.
- aes_ext.c: provider handles opened as type 24 are remembered (reference counted); on them kexnt makes AES-128/192/256 keys:
  CryptGenKey, CryptImportKey (PLAINTEXTKEYBLOB), CryptDeriveKey, CryptDuplicateKey, CryptDestroyKey, CryptGet/SetKeyParam,
  CryptEncrypt/Decrypt (CBC, ECB, PKCS #5), CryptExportKey (PLAINTEXTKEYBLOB, SIMPLEBLOB to the provider's RSA key).
  authsha2_ext.c: HMAC with SHA-1 / SHA-256 keyed with such a key. Everything else goes to Windows unchanged. Not offered:
  CFB/OFB, import of an AES SIMPLEBLOB, AES in PP_ENUMALGS.
- The SIMPLEBLOB layout was measured, not assumed: probe probes/aeskey.c exports an RC4 key of Windows 98's own provider to a
  test RSA key and the private half unwraps it. Same probe with the new build: FIPS 197 vectors, CBC with padding, HMAC and
  CryptDeriveKey equal OpenSSL's / Python's results.
- Service pack: Office's setup calls MsiConfigureProductEx with PATCH="..." per update and no REINSTALL. (1) msicompat_ext.c
  needs_conversion took the first \x05SummaryInformation in the compound file's directory, which in these patches belongs to a
  transform: "no conversion needed", and Windows Installer 2.0 refused word count 5 (2754, 1637). root_summary() walks the
  root storage. (2) For a version-3 patch file only the summary is rewritten in a plain copy (copy_and_fix), and only when the
  patch is applied, not for MsiOpenDatabase / MsiGetSummaryInformation (setup inspects 70 patches). (3) Windows Installer
  2.0 registered the patch with every component "Action: Null"; 3.x picks the features itself. patch_each_w /
  cmd_reinstall_w: one transaction per patch, REINSTALL=ALL REINSTALLMODE=omus added when the caller gave neither.
  MsiApplyMultiplePatches goes the same way. KEXMSI.LOG lists the property names of these calls, never values.
- pipe_ext.c disk_rw: ReadFile/WriteFile of 8 KB or more (no OVERLAPPED, or the emulated one) whose buffer address and file
  position differ modulo 4 go through a 64 KB buffer placed at the position's page offset. Windows 98 transfers whole sectors
  directly from the program's memory; misaligned, ESDI_506 falls back to PIO in 1 KB pieces (rep outsw). Probe randcopy.c:
  1.3-1.6 MB/s falling to 0.2, against 14-90 MB/s. msi.dll copies a patch with one block of 0xDD7B bytes in between.
- Outlook 2010 SP2 (never seen before, SP2 had not been applied): imports StopTraceW (installer_ext.c), and reads HKLM\...\
  Windows NT\CurrentVersion\Time Zones; empty, it recurses until the stack overflows. KEXSETUP copies Windows 98's list there
  (timezones(); marked KexNG "TimeZonesAdded", removed by /u).

## Build 214 - OneNote 2010: the ink component, and an idle processor

- Why it did not start: OneNote's server test omits VER_PRODUCT_TYPE, so on every Windows it looks for CLSID InkDisp
  {937C1A34-...} (or WMI's Win32_ServerFeature "Desktop Experience"). ProPlusWW.msi carries the component (INKOBJ, INKED, INKDIV,
  TPCPS, WISPTIS, RTSCOM) with the condition "VersionNT<600 AND VersionNT>=500 AND IsTabletPC=0"; VersionNT is empty on 98.
- msicompat_ext.c ink_conditions(): in a package that has the feature OneNoteFiles, exactly that condition text is met on 98.
  ink_cached(): the same for the cached package of an installed product, at repair or patch.
- ink_ext.c: CoEnable/DisableCallCancellation, CoGetCancelObject, HDC_User* marshalling, SetupDiGetDeviceInterfaceDetailW, the event
  WinSta0_DesktopSwitch (WISPTIS waits on it unchecked and spins without it), WH_MOUSE_LL for WISPTIS only (the ink engine
  gets the mouse in no other way): the cursor is polled every 10 ms and the hook runs in the thread that installed it.
- KEXCPP60.DLL: INKOBJ/WISPTIS/INKDIV import two MSVCP60 functions (std::_Lockit), and a plain 98 has no MSVCP60. The import is served
  by this stand-in only for those files and only when no real MSVCP60.DLL is found (cpp_pic.c, veh_ext.c).
- ndr5_ext.c: an interface whose methods are all forwarded gets a private stub copy (KernelEx's patcher crashed on offset FFFF).
  setupapi_ext.c: SetupDiGetClassDevsExA has 6 parameters on 98 SE, kexnt pushed 7 since build 208.
- comsync_ext.c: CoWaitForMultipleHandles returns S_OK / WAIT_IO_COMPLETION after an APC; INKOBJ's input thread ended on E_UNEXPECTED.
- gdiguard_ext.c: CombineTransform (a stub in 98's GDI32, stored strokes landed off the page); CreateCompatibleBitmap
  up to 256x256 is cleared; a cursor with an alpha channel gets its mask from it (the pen cursor was noise).
- The processor never rested with OneNote or Outlook 2010 open. Two causes:
  (1) Windows 98: SetTimer on a timer that has expired but whose message was not read yet leaves QS_TIMER set for the life of the
  thread (probe qstimer.c: status 00100000, PeekMessage finds nothing; later timers still arrive). OneNote's idle loop tests
  GetQueueStatus and MsgWaitForMultipleObjectsEx(MWMO_INPUTAVAILABLE): 31000 rounds a second. qs_stale drops the bit when the
  thread's last look was an unfiltered PeekMessage that found nothing and nothing new was reported since.
  (2) MsgWaitForMultipleObjects(Ex) refuse one object behind two handles in a wait-any (error 87; probe dupwait.c). Outlook's MSO
  worker waits like that and retried without a pause. msgwait() waits on each object once, as build 194 did for the plain waits.
  Idle samples with HLT: OneNote 0 -> 42 of 45, Outlook 0 -> 42 of 45; Word, Excel, PowerPoint 40-43.
- Audio and video notes need Windows Media Format 9 (WMVCORE.DLL), which 98 does not have.

## Build 212 - LockServiceDatabase (an Office 2007 disc's AutoHotkey launcher)

- stubfix_ext.c: LockServiceDatabase, UnlockServiceDatabase, QueryServiceLockStatusA/W on KernelEx's placeholder service
  manager (0xCAFE). Windows 98's are stubs (error 120). AutoHotkey 1.0's A_IsAdmin on NT = OpenSCManager(SC_MANAGER_LOCK) +
  LockServiceDatabase, so a disc's Launcher.exe set to Windows XP said "You must be an Administrator to install Office
  2007" (reproduced on b211). The lock is one system-wide named event: a second locker gets 1055
  (ERROR_SERVICE_DATABASE_LOCKED); it ends with its process. Windows 98 programs keep Windows 98's stubs (gate).
- probes/svclock.c (0 fails; error 120 on b211). Full Office 2007 Enterprise install (setup.exe set to Windows XP) on a
  fresh Windows 98 SE + MSXML 3: completes, Word and Excel start. Without MSXML 3, setup ends at once
  (CoCreateInstance 80040154 in its log).

## Build 211 - opt-in Direct3D 9 layer (D3D9Layer)

- loader_ext.c layer_pick: the build-208 OpenGLLayer hook, generalised. HKLM\Software\KernelEx\KexNG "D3D9Layer" = the
  full path of a d3d9.dll layer (GfxEx's gfxd3d9.dll: Mypal 78's Direct3D 9 compositor needs vertex/pixel shader 2.0,
  a Radeon 9000's DirectX 9 driver has 1.1/1.4). Same rules as OpenGLLayer: modern programs only, LoadLibrary by
  name or from SYSTEM, not when the program ships its own copy, not for data-file loads, nothing while the value is
  absent or names a missing file.
- The layer must load Windows 98's SYSTEM\<dll> itself, by full path - which the hook would redirect back to the layer.
  Every LoadLibrary entry (A, W, ExA, ExW) now passes its caller's return address; a load coming from the layer module
  itself is not redirected. The comparison also uses short (8.3) paths: Windows 98 reports a module's long name, while
  the registry value may hold C:\PROGRA~1\... (found by an independent code review before any test).
- probes/d9pick.c: which module a program gets for d3d9.dll by bare name (A, W), SYSTEM path and data-file load, the
  HAL caps through it, and that the real D3D9.DLL is loaded beside the layer. VM (D3D9Layer = C:\PROGRA~1\GFXEX\
  GFXD3D9.DLL): modern program -> layer for all three, real d3d9 loaded by the layer; Windows 98 program -> SYSTEM's;
  kextest 864/0. Real PC: the same, HAL caps VS/PS 2.0 through the layer, 1.1/1.4 for the 9x program; Mypal 78's
  Direct3D 9 compositor passes its capability check and stops at its first ps_2_0 shader (GfxEx stage 2 translates
  those).

## Build 211 - Mypal 78 closes in 4 s: a closed pipe end's cancelled reads reach the completion port

- Symptom (real PC): after closing Mypal 78 its processes stayed 22-25 s, and in about 1 close in 3 they were still
  there after 180 s (once Gecko's "Shutdown Hang Terminator" fired). Same with the GfxEx Direct3D 9 layer on or off.
- Evidence: asyncshutdown log - profile-before-change waits on the three "ContentParent" blockers; the parent then
  TerminateProcess'es all three content processes about 20 s after sending them PContent::Msg_Shutdown (0x35004d, sent:
  KexNG\PipeRing). FinishShutdown (0x3500e4) never came back. KEXHANG dumps of the children during that time: main thread
  in ContentChild::ShutdownInternal (after "content-child-shutdown") -> ChildProfilerController -> nsIThread::Shutdown,
  spinning; "Chrome_ChildThread" in IPC::Channel::ChannelImpl::Close() right after its CloseHandle, waiting INFINITE in
  GetQueuedCompletionStatus. That channel (PProfiler) had a pending overlapped ReadFile; Close() does CancelIo +
  CloseHandle and waits for the cancelled read's completion packet.
- Cause: CloseHandle (sec_ext.c) dropped the handle's completion port association (iocp_ext.c kex_iocp_close); the pipe
  worker ended the cancelled request only afterwards, so kex_iocp_done2 found no association and the packet was lost
  (it also signalled the closed handle value). NT ends the I/O with STATUS_CANCELLED and still queues the packet.
- Fix: pipe_ext.c kex_pipe_close_ops, called by CloseHandle before kex_iocp_close: the handle's queued requests end at
  once as STATUS_CANCELLED, while the handle and its association still exist.
- probes/pipeclose.c (functions taken from kexnt.dll, as npping.c): pending read on a port-associated client/server end,
  CancelIo + CloseHandle or CloseHandle alone -> one packet, ERROR_OPERATION_ABORTED, Internal = STATUS_CANCELLED; a read
  that completed before the close -> one packet only. Real PC before: 4 FAIL (Internal cancelled, no packet); after: 34/34.
- Real PC, Mypal 78 (video playing, open/play/close cycles): content processes now end themselves (TerminateProcess(self)
  = Gecko's QuickExit), the parent receives FinishShutdown from each and exits; all gone 4 s after the close.
- VM run2 (Mypal 78.1.2 release zip, about:blank, close + "Close Tabs"): build before the fix 27-28 s, both content
  processes TerminateProcess'ed by the parent (3/3); with the fix 6-10 s including the dialog click, content processes
  end themselves, no kills, no exceptions (10/10). Probe pipeclose in the VM: before 4 FAIL, after ALL PASS.
- Not this bug: once in 10 real-PC starts two content processes stayed at 3 threads, their main thread in Windows 98's
  IPCFGDLL.DLL DllMain -> DeviceIoControl to its network VxD (VDHCP/VNBT); the parent killed them at the close. Path:
  kexnt GetAdaptersAddresses (net_ext.c) -> 98's IPHLPAPI GetAdaptersInfo, whose first call loads IPCFGDLL.
  probes/gaistall.c (a plain Windows 98 program; n processes make that first call at the same moment): VM 2x5 and 4x3
  rounds all under 110 ms - not reproduced off the real PC, so nothing changed (cause unproven; the real PC's network adapters
  are the likely difference).
- hang_ext.c dump_thread: a KEXDUMP while Mypal was closing crashed a content process in kexnt (page fault reading
  EDI = 075c0000, page aligned, in the stack scan). The dumped thread runs on after GetThreadContext; each stack word
  was checked with IsBadReadPtr and then read, so a stack (or neighbouring page) that went away between the two faulted.
  Stack words, frames and wait-handle lists are now copied with ReadProcessMemory(own process), which Windows 98
  answers with FALSE / error 998 for reserved, decommitted and straddling ranges instead of faulting (checked in the
  VM). probes/dumprace.c (8 threads with deep stacks starting and ending while KEXDUMP runs every second): the race did
  not show in the VM with either build (it needs a stack freed at exactly the wrong moment), so the evidence is the real PC
  crash; with the change: 15 dumps, no crash, Mypal closes clean.
- VM run2 SNAP (no ZENFIX9X; Ryzen 3900XT host) with both changes: 39 of 40 Mypal closes clean in 5-10 s (fresh
  profiles, fresh copies, right after 40 KEXDUMPs, 15 in a row). The other one: the main process hung after its content
  processes had ended and Gecko's terminator fired ("Shutdown too long, probably frozen"); not reproduced. Later the
  same unpatched VM froze whole (CPU halted in the BIOS idle loop) while Mypal started - the known Zen 2 / unpatched
  Windows 98 crashes - so that one hang is not counted for or against KexNG.
- Re-check on the same VM with ZENFIX9X applied (final build): kextest 864 passed, 0 failed (three runs); Mypal 10 of 10
  closes clean in 8-9 s, no process killed. After the first kextest run one kextest child process stayed behind and
  kept the console window open, and the shutdown that followed hung; this did not happen again in three more kextest
  runs (one with the previous build, two with this one), and an older build showed the same leftover console once, so
  it is not caused by this change.

## Build 209 - .NET 2.0 inside a Windows 98 program; DirectX 9.0c on real hardware

- kexver.c profile 15 (WINXPSP3): KEXSETUP's module rules give the .NET Framework's DLLs (*\MICROSOFT.NET\FRAMEWORK\*,
  *\MICROSOFT.NET\ASSEMBLY\*, *\MSCOREE.DLL) Windows XP SP3 for .NET programs (modern processes, where kexnt repairs
  the CLR's NT-only thread-block reads). A Windows 98 program that loads the CLR in-process got XP too: the DirectX 9.0c
  December 2006 setup (DXSETUP, subsystem 4.0) installs Managed DirectX through fusion/mscorwks 2.0, which then read
  fs:[0xE10 + slot*4] (NT TEB TlsSlots; `64 a1 b4 0e 00 00` = mov eax, fs:[0xEB4]) -> general protection fault in
  DXSETUP on the real Windows 98 SE PC (core runtime installed, the Managed DirectX step and everything after it not).
  Now, inside a Windows 98 process, the runtimes that support Windows 9x get the real Windows 98: Framework\v1.*,
  v2.0.*, v3.* modules and a 2.0 SYSTEM\mscoree.dll. The .NET 4 loader shim (an mscoree.dll exporting
  CLRCreateInstance), Framework\v4.0.30319 (mscoreei.dll) and the .NET 4 assembly cache keep Windows XP: a first
  version gave every .NET module Windows 98, and in the VM (.NET 4.8 installed, its shim hosts CLR 2.0 too) DXSETUP
  then ended at once at its CLR version query (exit code 0xBAD1BAD1). VM run2 SNAP, DXSETUP /silent: b208 = GPF in
  DXSETUP after "CLR version number = 2.0.50727" (same as the real PC); this build = "Installation succeeded need
  restart", all nine Managed DirectX packages; kextest 864/0.
- probes/d3d9caps.c: d3d9.dll load, adapter caps, device + render-target creation. On the real PC after the DirectX 9.0c
  core install + restart: VS 1.1, PS 1.4, 2048x2048 textures, 6 simultaneous textures, HAL device with hardware and
  software vertex processing, A8R8G8B8 render-target textures - same as a 9x program and as a modern one.

## Build 207 - Basilisk on real hardware: api-set thunks, DNSAPI.DnsFree

Found on a real Windows 98 SE PC; each cause proven in the VM.
- gen_apiset_thunks.py: a lazy thunk that could not resolve its function called FatalAppExitA. Reached during DLL
  start-up (ucrtbase.dll's imports) on Windows 98 that left USER.EXE broken: Explorer faulted in USER.EXE
  (0006:27d8, ESP 0), then every program GP-faulted in USER.EXE 0001:0200, blue screens 0D/0E in a loop. Now a USER32
  MessageBoxA (loaded at that point; shells must not import USER32) and ExitProcess(STATUS_ENTRYPOINT_NOT_FOUND).
- ntfacade_ext.c built_for_9x: the build-182 rule that hides VerifyVersionInfoA/W from GetProcAddress callers built for
  9x also hit KernelEx-NG's own api-set DLLs (subsystem 4.0), so their thunks never got the function the NT-built
  importer is entitled to. Basilisk's ucrtbase 10.0.26100 imports VerifyVersionInfoW from
  api-ms-win-core-kernel32-legacy-l1-1-1 and ended at start. Modules that export KexApiSetInfo (decorated
  "KexApiSetInfo@0") are no longer treated as 9x-built. Probe vvc.c: WINXP mode -> TRUE, Default mode -> FALSE/1150.
- sysdll_ext.c kex_DnsFree (DNSAPI): UXP's DNS service loads Dnsapi.dll and needs DnsQuery_A and DnsFree. Windows 2000's
  DNSAPI.DLL 5.00.2181.1 (Active Directory Client Extensions for 9x put it in SYSTEM) has no DnsFree; nsDNSService
  failed, nsIOService::Init failed and the browser stopped at once with MOZ_CRASH(ssManager->Init() failed). KEXSETUP
  keeps an existing DNSAPI.DLL, so the stub (stubs.txt) is not installed there. kex_DnsFree passes to the loaded DLL's
  DnsRecordListFree (XP: the same function), else LocalFree. Proof: that DLL copied into the VM reproduced the abort;
  KEXDBG module lists of both machines differed only in DNSAPI.DLL.
- KernelEx 4.5.2015.9 (unofficial) under KernelEx-NG: forwarders in a program's own Microsoft api-ms-win-core-*.dll
  resolved 178 of 503 names as missing (all kexnt ones; 48 with 4.5.2 and the same KernelEx-NG), so Basilisk's
  ucrtbase.dll failed to load (CreateProcess error 31). KEXSETUP's heap patch is also skipped there. Only 4.5.2 is
  supported (README); that PC was switched to 4.5.2.

## Build 206 - Google Chrome 159 (Google's own installers, updater, uninstall)

Measured on VM 98d (clean 98 SE + KexNG); each item proven with a probe or KEXCRASH note before the change.
- Updater (system scope): its COM classes have AppID LocalService. svcrun_ext.c starts the recorded service when
  CoCreateInstance says REGDB_E_CLASSNOTREG (filedlg_ext.c hook) and emulates the service control dispatcher;
  CoInitializeSecurity gets the call without SD/NT5 EOAC flags; IServerSecurity::ImpersonateClient (98: E_NOTIMPL)
  answered by rpc_ext.c; registry key security through token_ext.c. Startup error 0x124fb gone. probes comlsvc, comsec.
- chrome_elf.dll error 1157: Chrome loads a private side-by-side assembly from its version folder. sxs_pic.c: a PIC hook
  in KernelEx's IsKnownDLL slot (jtab JTAB_KNO_DLL), shared page from _PageReserve/_PageCommit, PDB = **ppdbCur,
  pExeMODREF +98h; module table from KERNEL32 ordinal 23. KexSxsDiag/KexSxsSteps exports for probes/sxsdiag.c.
- Renderer "Aw, Snap" in a protected section: 98 shares read-only DLL pages between processes; small RO data sections
  made per-process (veh_ext.c big_small_on).
- Online installer "system call level is not correct" (0xc1): 98's image pager keeps 16-bit file page numbers, so
  resources past 256 MB file offset read wrong. res_ext.c BRM: resources of the EXE mirrored from the file
  (KexNG\BigResMirror). probes cpopen, pesec.
- Header text in Marlett glyphs: 98's font mapper picks a symbol font for a missing face with DEFAULT_CHARSET;
  gdiguard_ext.c uses Tahoma (KexNG\NoFontFallback). probes/fontmap.c.
- Shortcuts: IShellLink tear-offs (assoc_ext.c), SHGetFolderPath CSIDL_COMMON_* from the shell's own
  "Shell Folders" record (sysdll_ext.c). probes/lnkprobe.c.
- First-run UI freeze: crash-log module naming took the loader lock under a spin lock; crashlog_ext.c names modules
  without GetModuleFileNameA.
- Uninstall left chrome.exe: 98's GetModuleFileName returns capitals, Chromium's FilePath::IsParent is case-sensitive.
  ntfacade_ext.c spells each component as FindFirstFile has it (KexNG\NoModuleNameCase). probes/gmfn.c.
- Uninstall hung after "Uninstall": ShellExecuteExW(open, survey URL, SEE_MASK_NOASYNC) never returned. Two causes
  (probes/shex.c): KernelEx 4.5's ShellExecuteExA_fix tests strpbrk(file, ".exe") (any '.', 'e', 'x') and
  CreateProcess'es URLs and documents - non-.exe "open" now goes to 98's SHELL32 (W through its ANSI call; 98's W is a
  stub) (KexNG\NoShellExecFix); and 98's shell DDE to the browser fails inside a process with an NT profile - URLs go
  to rundll32 url.dll,FileProtocolHandler in its own process (KexNG\NoUrlHelper). Result: TRUE hInstApp 2Ah.
- No page ever drew once GetModuleFileName gave the real case (Chrome then saw it was started by its own DLL loader and
  turned on code integrity for renderers): Chromium's sandbox builds the rule that lets a renderer load chrome_elf.dll
  from NtQueryObject(ObjectNameInformation) (signed_policy.cc GenerateRules), which kexnt answered with an empty name;
  AddStringMatch("") failed, AllowExtraDll returned SBOX_ERROR_BAD_PARAMS and every renderer launch was abandoned.
  chrome_ext.c answers "\Device\HarddiskVolumeN\path" for file/folder handles it knows (KexNG\NoObjectFileName).
- VM froze in the VMM allocator after a few Chrome sessions, or hung at restart (EIP C0034B8E; vmmslots.py: free count
  above the real free slots). Two Windows 98 VMM double frees, both caught at the free with dfree2.py (gdb stub started
  from the QEMU monitor: `gdbserver tcp:127.0.0.1:1236`; cave = KEXALIAS control proc - 0x370 from ALIASLOOP mode 9):
  (1) unnamed SEC_IMAGE PAGE_EXECUTE sections of chrome_elf.dll, already loaded, one per code-integrity renderer launch
  (probes/secexec.c: 4 sections -> count 2 off) - read-only executable mappings now get build 148's shared name
  (shm_ext.c, KexNG\NoExecSectionName); (2) plain Windows 98 frees a slot twice when CreateFileMapping runs in several
  processes on one open file object while one of them has a mapping (probes/xdup.c: parent maps, 2/4 children map the
  inherited handle -> 1/3 off; children opening the file themselves or viewing the parent's mapping handle -> exact; a
  shared name for all of them did not help). Chrome's browser hands its font file handles to every renderer. A
  read-only mapping of a disk file this process never opened (no kexnt CreateFile record or path), up to 16 MB, is now a
  page-file copy filled through the handle (KexNG\NoForeignCopy). Chrome sessions: 3-6 slots off each before, exact
  after; restarts no longer hang. KexNG\MapTrace=1 logs every file mapping (process, handle, protection, path).
- Known gaps: Widevine DRM (CDM writes its read-only .fptable expecting an exception); uninstall leaves
  Installer\setup.exe (98 cannot delete a running program); three profile files stay locked until reboot after Chrome
  closes; the Google updater's own uninstall needs cmd.exe.

## Build 205 - no thread half-created while its process is ended (leftover sandboxed Chromium processes)

- Seen since build 201 with SandboxEnforce=1: a Chromium child (GPU process after TerminateProcess(self), renderers
  ended by the browser) stayed listed with 1 thread until reboot; TerminateProcess on it returned TRUE and changed
  nothing; KXSBX never got its DESTROY_PROCESS. VM 98d: --no-sandbox 0 leftovers in 3 runs, sandbox with NoSbxVxd=1
  4 in 3 runs (so not KXSBX). probes/suspterm.c: a suspended thread does not cause it; probes/holders.c: no process
  holds a handle to the dead one. QEMU monitor on its PDB: +2Ch threads 1 / not terminated 1 / ring-0 threads 1; the
  one TDB in its thread list has exception list -1, its VMM THCB's client registers are the initial ones (EIP 204h,
  ESP 1000h), and probes/rpm.c read the top of its stack: KERNEL32+168ec, CHROME.DLL+7142aa0 (Chromium's thread
  entry) - a thread that was being created when the process was ended and never ran.
- threadterm_ext.c: one named mutex per process (KXCT_<Windows 98 id>). kex_CreateThread holds it around the real
  CreateThread (+ TebOle's resume); TerminateProcess(self) / ExitProcess (and the job owner watch) take it and mark the
  process as ending, a later CreateThread fails with ERROR_ACCESS_DENIED (NT: STATUS_PROCESS_IS_TERMINATING);
  TerminateProcess of another process and job kill-on-close hold the target's mutex across TerminateProcess and a
  2 s wait. Bounded waits (3 s). KexNG\ThreadTermGuard=0: as before.

## Build 204 - GDI+ decodes JPEG without WIC (Groove pictures)

Groove's login dialog and banners showed "Invalid or unsupported image format." (drawn by Groove when
GdipCreateBitmapFromStream fails). GDIPDBG trace + a temporary line in kx_decode_fallback: Wine's WIC decoders are not
there on 98, the fallback decoded the BMPs but every failing stream was JFIF (FF D8 FF E0, 7-30 KB). kxdecode.c
ole_decode: JPEG (FF D8 FF) through OLEAUT32 OleLoadPicture (Windows 98 + IE) -> PICTYPE_BITMAP handle -> GetDIBits
32-bit top-down, alpha 255; raw format ImageFormatJPEG. probes/gdipwine.c: 16x8 JPEG from a stream - size, red/blue
pixels, raw format. Result: Groove's login dialog shows its green background and logo.

## Build 203 - ACG with thread opt-out (sandboxed Chromium did not start for a user)

- User report (own VM, build 202, SBXON + AUDITON): Chromium did not start. KEXCRASH_chrome.LOG: the browser process's
  SetProcessMitigationPolicy(ProcessDynamicCodePolicy, flags 3 = ProhibitDynamicCode | AllowThreadOptOut) was refused
  ("mitigation refused", mitig_ext.c accepted only bits 0 and 2), then int3 = process_mitigations.cc:88 CHECK. Chromium
  asks for it in the browser process when the feature BrowserDynamicCodeDisabled is on (the user's profile has it from
  its field-trial seed; fresh test profiles do not). Reproduced in VM 98d with --enable-features=BrowserDynamicCodeDisabled.
- mitig_ext.c: AllowThreadOptOut accepted; SetThreadInformation(ThreadDynamicCodePolicy) records the calling thread's
  opt-out in a TLS slot (only the calling thread; other threads ERROR_NOT_SUPPORTED), GetThreadInformation reads it;
  the ACG checks (VirtualAlloc / VirtualProtect / executable views) pass for an opted-out thread while the process
  policy has AllowThreadOptOut, as on NT. Only with SandboxEnforce=1 and SandboxACG on; otherwise unchanged.
- probes/acgcheck.c "optout" mode: flags 3 accepted, a non-opted thread blocked, the opted-out thread allocates RWX and
  runs generated code, clearing the opt-out blocks again; flags 2 alone accepted as on NT (nothing prohibited).
- Result (98d, feature on, SBXON + AUDITON): browser starts, ACG flags 3 applied, one browser thread opts out, 17
  processes, 25 registered with KXSBX, no FATAL.

## Build 202 - sandbox switches as .REG files on the CD; CHRVAR removed

- tests/sandbox/ -> CD TOOLS\SANDBOX: SBXON/SBXOFF (SandboxEnforce), AUDITON/AUDITOFF (SbxVxdAudit), VXDOFF/VXDON
  (NoSbxVxd), ACGOFF/ACGON (SandboxACG), SIGOFF/SIGON (SandboxSigPolicy), DEFAULTS, README.TXT, and SBXVXD.EXE built
  from probes/sbxvxd.c ("SBXVXD dump <file>": the driver's state, events and last 2048 verdicts; without "dump" its
  self-test). The values are not created by KEXSETUP (a missing value = its default), so regedit shows none of them
  after a fresh install.
- probes/sbxvxd.c opens the installed driver (<KernelEx InstallDir>\KXSBX.VXD) when none lies next to it, before
  \\.\KXSBX.VXD: Windows keeps the first KXSBX loaded for the whole boot, so the tool must not load another copy.
- tests/chrvar.c and the CHRVAR1-14.BAT launchers removed from the build and the CD (no longer used).

## Build 201 - experimental Chromium sandbox support (M5), off by default

Merges branch chrome (M5 S1-S7, see "Chromium sandbox work" below) into main. With HKLM\Software\KernelEx\KexNG
SandboxEnforce=1 Chromium 159 runs WITHOUT --no-sandbox: restricted tokens and access checks, window stations and
desktops, job limits, the three mitigations Chromium asks for, NT-call routing to the broker, and KXSBX.VXD (ring 0:
files, registry writes, DOS disk access, DPMI from 32-bit code) - installed by KEXSETUP, used only for processes that
Chromium has locked down. Switches: NoSbxVxd=1 (no ring-0 part), SbxVxdAudit=1 (ring 0 logs, refuses nothing). It is
enforcement, NOT an isolation boundary (S4 no-go: shared arena, 16-bit code, ports, no NX). With SandboxEnforce=0
(default) behaviour is that of build 196.
- Found while testing this build: KXSBX kept ONE global set of allowed paths, defined by the first registration made
  while none was active. Each program registers its own folder and log path, so a process registering while another
  program's registration was still active got that program's paths (measured after kextest + the probes: 14 Chromium
  processes registered, every write of KEXCRASH_chrome.LOG refused, 965 times; a leftover chrome.exe held a
  registration). Two different sandboxed browsers at once would hit the same. Now each registration points to its own
  path set (identical sets shared, NSET 8 at once, none free -> REGISTER fails with 8). probes/sbxvxd.c: two children
  registered at once with different write paths, each may write only its own.
- Makefile: build 200's kextls.dll (no -mno-sse) and KXTLSOLE.EXE (MinGW's SSE printf) failed check_nosse; both now
  get the project's no-SSE flags.
- token_ext.c notes (no behaviour change) when a sandboxed child's token cannot be recorded or CreateProcessAsUser's
  token is not in the table, with the table's usage.

## Build 200 - static TLS for DLLs that Windows' own LoadLibrary loads (K-Lite VSFilter in Windows Media Player)

User report (VMware VM, build 190): Windows Media Player 9 answered every MP4 with 0x80040240 ("media type not
recognized"); a DirectShow RenderFile test (DSHOWTEST) ended with "Microsoft Visual C++ Runtime Library: Runtime
Error"; KEXCRASH: C++ throw `.?AVbad_array_new_length@std@@` at VSFILTER.DLL+161f60, called from VSFILTER+4b4aa
(`__scrt_throw_std_bad_array_new_length`) <- +58d8a <- ... <- +75ab5 <- OLE32 <- DEVENUM+4fc4 <- QUARTZ. K-Lite 20.2's
DirectVobSub (VSFILTER.DLL) is created by DEVENUM while the graph is built and threw inside its constructor path.

Proof chain (probes/vsfprobe.c: CoCreateInstance of DirectVobSub inside its own SEH frame, logs the x87 state of the
first exception's CONTEXT and VSFilter's TLS index variable):
- VSFILTER+58d00 is ATL `CAtlMap` growth: bins = (count + 1) / m_fOptimalLoad, a result >= 2^32 or NaN keeps the
  size at 0xFFFFFFFF -> new[] -> bad_array_new_length. x87 status at the throw = 0024 (ZE + PE): division by zero;
  m_fOptimalLoad = 0.0 - the map (global at VSFILTER+1c04c4, pointer +1c04f8) was never constructed.
- VSFILTER+4b700 is an MSVC thread-safe static ("magic static"): it compares the guard with `_Init_thread_epoch`,
  read as fs:[2Ch][_tls_index]+4. VSFilter's `_tls_index` (VSFILTER+1bf92c) was still 0 (its file value): Windows 98
  sets up static TLS only for modules loaded at process start, and kexnt's own setup (tls_ext.c) only ran for loads
  through kexnt's LoadLibrary. OLE32 is a Windows 98 DLL and loads filters with Windows' LoadLibrary. Slot 0 belonged
  to another module and held 0 -> epoch 0, guard 0 -> "already initialised" -> constructor skipped.
- Fix: the DLL-entry hook (veh_ext.c entry_inner) now also handles DLL_PROCESS_ATTACH of a DLL that did NOT come
  through kexnt's LoadLibrary: tls_ext.c kex_tls_foreign sets up its static TLS (TlsAlloc'd slot, blocks for every
  thread, callbacks) before its DllMain, as Vista+ does, when the module was not in kexnt's module snapshot (taken
  at the first kexnt LoadLibrary and now also when the DLL-entry hook goes live; every module present then had its
  TLS from Windows or is left as before) or is one of ours that was freed and loaded again.
- Coverage: the hook must be live, i.e. a modern DLL loaded before (in WMP: LAV Splitter / LAV's runtime pulls in an
  api-ms shell -> peb_ext -> kex_ent_ensure). VSFilter alone in a pure Windows 98 program is NOT covered: its own CRT
  loads api-ms-win-core-fibers inside VSFilter's DllMain, after the point where its TLS would have to exist
  (vsfprobe `0` still throws; `0a` = shell first: OK).
- Test: kextest [TLS DLL via OLE32] runs KXTLSOLE.EXE (subsystem 4.0): api-ms shell first, then CoGetClassObject of a
  copy of kextls.dll registered as an in-process COM server; it reads kextls.c `native_value`, a variable in the .tls
  template read through fs:[2Ch][_tls_index] (system GCC compiles `__thread` as EMULATED TLS - __emutls_get_address -
  so the older [TLS DLL] test's tls_value never touches the slot). Before: result 26 (0 inside DllMain); after: pass.
- Results (run2 SNAP=1 + this ISO): kextest 860/0; VSFilter CoCreateInstance S_OK (both CLSIDs, shell first);
  DSHOWTEST RenderFile of an H.264 MP4 = S_OK with VSFilter registered (LAV Splitter -> LAV Video/Audio -> renderers);
  WMP 6.4 plays it (4 plays; one other try crashed once at EIP 00b6b3fc in heap, EBP=1 - the host's Zen 2 stack
  garbage pattern, not repeated in 3 reruns). WMP 9 itself is not in the test VMs. Built and tested as b200: kextest 864/0.

## Build 192 - out-of-memory diagnostics for a Discord tab (no behaviour change)

- A user's Discord tab (Chromium 159, receiving a screen share in a voice call) ended with Chrome's out-of-memory
  exception E0000008 twice (allocations of 2.6 MB and 9.5 MB). Its 2 GB were full: ~950 MB in Chrome allocator blocks
  of ~2 MB with ~20% in use, Chrome's 512 MB emergency reserve, chrome.dll; kexnt had placed 9.5 MB frame buffers
  above 2 GB (laa_ext.c) many times before the last one was refused - and the reason was not logged: Chrome's
  repeated 1 GB / 772 MB reservation tries ("too big") had used up the shared budget of 20 refusal notes.
- laa_ext.c: a note budget per refusal reason (too big: 20, others: 100); kex_laa_lend_at notes its refusals that
  were silent (5 the 2 GB are not tight, 6 the address is not free, 7 Windows refused). mem_ext.c: reservation
  failures under 32 MB have their own budget of 60; "refused in the shared arena" notes 40 instead of 10.
- A 1080p WebRTC stream received in one tab (QEMU test VM, 20 min, ~3000 frames decoded) did not fill the tab's 2 GB:
  the trigger needs Discord's page itself.

## Build 198 - EnumDisplaySettings: current mode and refresh rate (Geometry Dash)

User report (own VMware VM, SoftGPU): Geometry Dash 2.1 showed no menu background or animations, no music or sound,
levels never opened, menus slow. Reproduced in 98e (std VGA and QEMU vmware-svga + SoftGPU). Proved in the gdb stub:
GD's own CCApplication::run (libcocos2d+c1130) computes the frame time as (elapsed QPC intervals) x the frame length,
and with vsync on (flag +0x90) the frame length is +0x8c = 1/refreshRate = inf; CCDirector::calculateDeltaTime is
never used. FMOD's output (KEXAUDIO) received only zeros (the music's fade-in never ran) and stayed silent with
KEXAUDIO unregistered as well; menuLoop.mp3 was streamed at play rate. Probe dfreq.c: Windows 98 EnumDisplaySettings
reports dmDisplayFrequency 0 for every mode and returns TRUE with an all-zero DEVMODE for ENUM_CURRENT_SETTINGS;
GLFW takes the refresh rate from there. gdiguard_ext.c devmode_freq (after devmode_fix): for ENUM_CURRENT_SETTINGS /
ENUM_REGISTRY_SETTINGS missing width/height/depth come from GetDeviceCaps (HORZRES/VERTRES/BITSPIXEL*PLANES); a
frequency of 0 or 1 becomes GetDeviceCaps(VREFRESH) when above 1, else 60 (listed modes: 60); DM_ bits set. Only when
the caller's dmSize covers dmDisplayFrequency. Result: menu background, ground and running icons, music (QEMU
wavcapture peak 23564, before 0), Stereo Madness starts. kextest: current mode = screen, rates > 1.

## Build 196 - kexaudio out of WINMM's shared lock during playback (VLC crashes); KernelEx tab browser check

User report (own machine, build 190): VLC crashed three times while playing - "invalid page fault in KERNEL32 at
bff7b9a6" = EnterCriticalSection raising for an invalid lock (ESI bfdfa13c = WINMM+a13c), twice WINMM+4a96 reading
47d / 588 (a broken list entry inside that lock); always kexaudio's engine thread in waveOutPrepareHeader
(WINMM+4c3b -> +4a76 / +4a96, through kexnt's guard). Every crash session had two VLCs running. Reproduced in the 98e
VM: two VLCs playing the user's MP4 -> the first crashed after ~18 min with the same registers; the second (device
busy) re-ran IAudioClient::Initialize ~65 times a second (KEXCRASH counts: ~4000 waveOutOpen per 30 s, two failing
opens per attempt). WINMM.DLL's waveOutOpen/Close/PrepareHeader/UnprepareHeader share the lock WINMM+a13c (with +a120,
+a188) in memory shared by all processes; waveOutWrite / waveInAddBuffer do not take it (WINMM+5d2e: copies the
caller's dwBufferLength into its shadow header on every write). Not reproduced with single-process probes (tight
prepare loops with 1000 WINMM-loading processes, with ReinitializeCriticalSection on the lock, with another process
opening in a loop) - the exact interleaving inside WINMM is not known. kexaudio now (a) prepares each waveOut / waveIn
header once at full block size when the device opens and reuses it (length per write), unprepares at close only;
(b) after a waveOutOpen fails with MMSYSERR_ALLOCATED, answers AUDCLNT_E_DEVICE_IN_USE for one second without
calling WINMM. Result: two VLCs 40 min, both playing (waveOutWrite ~250 per 30 s each), no crash; with the card held
by another process VLC's retries reach WINMM once a second ("device in use" in KEXAUDIO.LOG).
sheet.dll is_browser: a subfolder counts only when its name is a version number (Chrome: chrome.exe +
150.0.7871.255\chrome.dll); before, any folder with chrome.dll made every program beside it a "browser".

## Build 195 - WM_MEASUREITEM item data of HASSTRINGS owner-draw lists (Outlook error display)

Outlook 2007's Send/Receive Progress dialog lists errors in an owner-draw variable list box with LBS_HASSTRINGS
(control 0x1221). On LB_ADDSTRING it gets WM_MEASUREITEM (msg 0x2C via OUTLOOK+6f57f0 -> vt+0x68 -> OUTLOOK+27d027)
and measures the item with DrawTextW(itemData, -1, DT_CALCRECT|DT_WORDBREAK|DT_NOPREFIX): on NT itemData is the
program's string pointer. Windows 98's 16-bit list box passes a 16:16 pointer to its own copy (seen: 110f0000,
0eff0000; probe lbmeas.c: ANSI and W, HASSTRINGS -> 1b270000 for 0040a144; without HASSTRINGS the program's value),
UNICOWS read it -> crash at UNICOWS+af19. gdiguard_ext.c: kex_SendMessageW (was a plain UG pass-through) and the
guard dispatcher for SendMessageA / SendDlgItemMessageA/W: for LB_ADDSTRING/LB_INSERTSTRING/CB_ADDSTRING/
CB_INSERTSTRING to an owner-draw ListBox/ComboLBox/ComboBox with HASSTRINGS, a WH_CALLWNDPROC hook on the calling
thread for that call only replaces a WM_MEASUREITEM itemData that is not the program's pointer and has offset 0
(16:16) by the program's pointer (per-thread state in a TLS slot, nested calls chain). kextest: W and A adds measure
with the passed pointer (859/0). Outlook: Send/Receive -> Errors tab shows the server error text; no crash.

## Build 194 - wait-any with the same object twice (OneNote hang)

OneNote's main thread (ONMain+12bf9, see build 191) waits for a child job of Office's MSO job queue (MSO object
vt 32b01db8, queue manager vt 32b01d3c: pending list +0x38 with the job in state 1, idle workers +0x48). The worker
threads wait in WaitForMultipleObjectsEx(any) at MSO+1fa65 on their event plus the handle each waiting job watches
(job +0x20, collected at MSO+1e834). Two jobs watched DuplicateHandle copies of one semaphore: handles 314/31c, both
K32 object c1d38180. Windows 98 fails any wait listing one object twice with 87 (probe DUPWAIT: semaphore + its
duplicate, or one handle twice -> WAIT_FAILED 87; distinct -> 258); NT allows duplicates in a wait-any. The worker
looped on WAIT_FAILED (the queue's run counters rose by thousands per second) and never ran a queued job.
wait_ext.c kex_WaitForMultipleObjects(Ex): only when Windows fails a wait-any with 87, wait once more on each
distinct K32 object (kex_k32_object) and map the result to the caller's first index of that object (NT reports the
lowest signalled index); a wait-all keeps the error (as NT). OneNote: Activation Wizard cancel -> Windows Desktop
Search prompt -> "no notebooks open"; close -> ExitProcess 0. kextest: semaphore + duplicate -> 258, then index 1.
Found by: hardware breakpoints on the hang-path wait (object/child/queue dumps), sampling the VM (EIPs in the MSO
scheduler), a breakpoint at the worker's wait (WAIT_FAILED each time), a temporary kexnt wrapper logging the failing
call's handles with K32 types and object pointers.

## Build 193 - KernelEx extended TLS index (Groove exit crash)

KernelEx 4.5.2 TlsAlloc_new (apilibs/kexbasen/kernel32/TlsExt.c): the native scan's inner loop condition is
`j < 32, index < TLS_SIZE-1` (comma: only the index test counts), so with natives full it leaves word 2 at index 79
and the outer `index += 32` makes the extended scan start at 111: bit b is returned as 111 + b. TlsFree_new,
TlsGetValue_new and TlsSetValue_new use index - 79 = b. Every free failed with 87 (measured in Groove: all of
0x7f..0x8b, also 0x88 freed right after its alloc). Groove's CRYPTOPP.DLL throws ThreadLocalStorage::Err from
DLL_PROCESS_DETACH -> unhandled at KERNEL32+2dfff on every exit. veh_ext.c kex_TlsAlloc (programs kexnt serves; prev
= KEXBASEN TlsAlloc_new) now returns r - 32 for 111 <= r < 1135, i.e. 79 + b, consistent with KernelEx's own
TlsFree/TlsGetValue/TlsSetValue. Modules that call KernelEx's TlsAlloc directly still get 111 + b (unchanged).
Groove: account created (test values), login, Launchbar, File > Exit -> ExitProcess 0. kextest checks TlsFree of
kexnt's TLS slots (kextest itself only gets native ones).

## Build 191 - Office 2007 Groove: MSFTEDIT.DLL stand-in, low-level hooks

- Groove (GROOVE.EXE): GrooveTextTools LoadLibraryW("MSFTEDIT.DLL") for CreateTextServices (Rich Edit 4.1, an XP SP1+
  system DLL) failed -> E_FAIL -> GCError -> TerminateProcess. New `msftedit/msftedit.c` -> SYSTEM\MSFTEDIT.DLL (no
  Microsoft code): loads Common Files\Microsoft Shared\OFFICE12/OFFICE14/OFFICE11\RICHED20.DLL, else RICHED20.DLL,
  forwards CreateTextServices, ShutdownTextServices, REExtendedRegisterClass, RichEditANSIWndProc,
  RichEdit10ANSIWndProc, exports the IID_ITextServices/ITextHost/ITextHost2/IRichEditOle/IRichEditOleCallback data and
  registers RICHEDIT50W as a copy of the newest Rich Edit class. KEXSETUP installs it like PIDGEN/HAL (nt_data_dll:
  only where SYSTEM has none, /u removes it only if still ours); a program's own MSFTEDIT.DLL in its folder wins.
- Then GrooveTransceiver: SetWindowsHookExW(13 = WH_KEYBOARD_LL) at GROOVETRANSCEIVER+ecb8 returned NULL on 98 ->
  E_FAIL -> TerminateProcess (its hook only records the last keystroke time). gdiguard_ext.c kexg_dispatch: types 13/14
  (WH_KEYBOARD_LL / WH_MOUSE_LL) get a kexnt handle (16 slots) that Windows never calls; UnhookWindowsHookEx of it
  returns TRUE. 98 has no system-wide input hook that runs in the installing thread; a global WH_KEYBOARD hook would
  inject the program's DLL into every process. Result: Groove shows its Account Configuration Wizard; cancel shows the
  Activation Wizard; Groove keeps running in the background.
- CreateFile success: ERROR_ALREADY_EXISTS kept only for CREATE_ALWAYS/OPEN_ALWAYS (as NT).
- OneNote hang (fixed in build 194): main thread in WaitForMultipleObjectsEx(n, waitAll, INFINITE, alertable) at ONMain+12bf9 via
  1267e <- 2e26c (window-message handler, vt+0x20, msg > 0x1f3); handles come from the op object's vt+0x14
  (ONMain 33ed2702: lazily CreateEventW(manual) at +0x34, initial state from vt+0x10). The same object is waited on
  repeatedly (alertable wake-ups: waitable-timer APCs) and never signalled. Seen on close and on cancelling the
  Activation Wizard. Not overlapped I/O (OVP probe), not ONENOTEM.EXE.
- Groove banner "Invalid or unsupported" (open): not a string in GrooveUIFramework/Util/CommonComponents/AccountMgr.

## Build 190 - Office 2007: Outlook, OneNote, Setup product key; NT 5 COM proxies

Found with the new diagnostics: KexNG\FileTrace (+FileTraceExe) logs every routed file call to KEXFT_<program>.LOG
(ftrace_ext.c: the real implementations are kex_<api>_0, the exported kex_<api> adds the log line); KEXDUMP (hang_ext.c)
with KexNG\HangStackMax, each EBP frame's arguments and, for a wait, its handles' Windows 98 object types; QEMU gdbstub
step-over traces of the failing function.
- GetOverlappedResult on a disk file: Windows 98 refuses the handle (error 6) although kexnt completed the emulated
  overlapped read/write and filled the OVERLAPPED; answered from the OVERLAPPED (pipe_ext.c). Outlook's MSPST32 took
  the failed check as a failed header write and deleted every new .pst. Directory handles too (ReadDirectoryChangesW
  is kexnt's); CancelIo on a directory handle completes its pending watches as cancelled.
- CreatePrivateObjectSecurity / DestroyPrivateObjectSecurity (98 stubs, 120): self-relative descriptor from the creator
  or kexnt's token (secsid_ext.c). Outlook's connection manager - "Cannot open the Outlook window".
- AccessCheck sets GrantedAccess (base KernelEx left it 0): everything asked is granted, generic rights mapped.
- NdrDllGetClassObject (ndr5_ext.c): COM proxy/stub DLLs built by MIDL 6 (/Oicf, stub version 0x50002 - OLMAPI32, MSO)
  get translated copies of their ProxyFileInfo, proxy and stub vtables (procedures translated as for plain RPC). Windows
  98's RPCRT4 runs stubless proxies internally (ObjectStublessClientN -> NdrClientCall2 inside RPCRT4), where the old
  engine misread the procedures and returned a wrong stack size; Outlook crashed at a "push ebx" with ESP above EBP.
- MsiIsProductElevatedA/W (MSI ordinals 214/215, 9x stubs): answered from MsiQueryProductState. GetUserNameExA/W:
  NameSamCompatible as on a non-domain XP. LookupAccountNameA/W: the logged-on user and Everyone. Office's Setup
  Controller ("Enter a Product Key") needs all three.
- CreateFileA/W set the last error on success (0 / ERROR_ALREADY_EXISTS) and kexnt's GetFileType keeps it: OneNote's
  My Documents write test reads GetLastError after a successful CreateFile + GetFileType.
- CryptAcquireContext: "Microsoft Strong Cryptographic Provider" -> the Enhanced provider (both are rsaenh.dll on NT).
- Environment, not KernelEx: Outlook's account settings need Outlook Express's account manager (MSOEACCT.DLL) and
  InfoPath IE 6 - install IE 6 SP1 with Outlook Express. Office without an accepted key enters reduced functionality
  mode after its trial starts (New/Save/Options disabled) - licensing, not a bug.
Open: OneNote's main thread waits at close for an event no thread signals (its notebook-folder watcher stays in its
wait); InfoPath spins in CDLMSO.DLL's PeekMessage loop on its start screen; Outlook can draw a mail-server error with
a junk string pointer (DrawTextW at OUTLOOK+27d06f); Groove shows no window.

## Build 189 - Microsoft Office 2007 installs and runs; Wine's GDI+; NT 5 RPC stubs

Office 2007 Enterprise (setup.exe with a KernelEx rule WINXPSP3) installs, and Word, Excel, PowerPoint, Access and
Publisher start and exit cleanly. Each cause was proven before the change (KEXIMP, MSI logs, QEMU gdbstub breakpoints):
- Setup: ndr5_ext.c runs NT 5 RPC stubs (NDR 0x50002, MIDL /robust, widl) on Windows 98's NDR 2.0 engine - a translated
  MIDL_STUB_DESC (Version 0x20000, NT 5 fields cleared, fCheckBounds off: RPCRT4 4.71 checks MaxCount instead of
  ActualCount for conformant strings) and the type format string rebuilt in the NT 4 form (6-byte correlation
  descriptors -> 4, FC_RANGE -> FC_STRUCT, offsets moved); procedures without the Oi2 extension. Office's Source Engine
  (OSE.EXE) answers. RpcImpersonateClient/RpcRevertToSelf(Ex) succeed (OpenThreadToken gives a token); Open* of a
  missing named object -> ERROR_FILE_NOT_FOUND as on NT (98: ERROR_INVALID_NAME); SetWindowTextW reports success;
  RegDeleteKey refuses keys with subkeys for modern callers (98 deletes the tree; system DLLs such as msi.dll keep 98's).
- kexver.c: an MSI custom action (*\MSI*.TMP, WIN98VER) inside a MODERN process answers the version calls with that
  process's NT profile (kexnt KexGateProfile); Office's ProcessBranding otherwise took its 9x path ("XmlSignature
  Verification failed for branding.xml", 1603). In Windows 98's own msiexec and for Java nothing changes.
- KEXSETUP default rules (WINXPSP3 unless noted):
  - *\OFFICE12\GROOV*.DLL = WINXP (module rule): Groove's icon overlay, loaded by Windows 98's Explorer. GrooveUtil's
    start-up code checks GetVersionExW for NT; on 98 the failed check builds an error report that checks again ->
    endless recursion, Explorer's stack overflowed at every start (hardware breakpoint at GrooveUtil 68f1bf02, the chain
    68f08e74 68f449a2 68f44a6c ... repeating). Explorer itself keeps Windows 98; the rule also matches GROOV~25.DLL.
  - *\OFFICE SETUP CONTROLLER\SETUP.EXE: Office's first-run setup controller (subsystem 4.0) checks MinOSRequirement
    VersionNT ("The specified program requires a newer version of Windows").
  - *\OFFICE12\WINWORD/EXCEL/POWERPNT/MSACCESS/MSPUB/ONENOTE/OUTLOOK/INFOPATH/GROOVE.EXE: every first start runs
    Office's per-user setup (REINSTALL=ProductNonBootFiles) through Windows Installer 2.0 INSIDE the program. As a 9x
    process it failed every time: CA_ExportTempHxDs (an NT DLL) got Windows 98's CryptAcquireContextW stub (0x78), then
    InstallServices / ExecSecureObjects found no services (1923) -> 1603 and rollback; Word could not open
    Building Blocks.dotx and hung at close ("Contacting ... for information"), Excel stayed at its splash screen. As a
    modern process the same setup completes ("Configuration completed successfully").
  - *\OFFICE12\USP10.DLL = WINXP (module rule): KernelEx 4.5.2 installs the flag *\USP10.DLL = 1 (KernelEx off) for
    Windows 98's USP10, which kexbasen uses. Office's own Uniscribe (imports RegOpenKeyExW & co.) then failed to load
    (LoadLibrary error 31; a renamed copy loaded), kexbasen's delay-load of USP10 (ScriptGetCMap, from the program's own
    folder first) raised c06d007e and Publisher crashed at start and exit. KernelEx takes the first matching wildcard in
    sorted order: *\OFFICE12\USP10.DLL sorts before *\USP10.DLL.
- kexnt for OneNote and Outlook (KEXIMP in WINXPSP3 mode; they failed with CreateProcess error 31):
  SHCreateFileExtractIconW (SHELL32 #743, E_NOTIMPL until the build after 214), NetShareDel; CredReadW/CredWriteW (nothing stored, as CredReadA);
  SystemFunction040/041 = RtlEncryptMemory/RtlDecryptMemory (in place, size multiple of 8, ChaCha20 keystream: a
  per-process random key, or the user's DPAPI key for CROSS_PROCESS/SAME_LOGON); the delay-loads GetBestInterfaceEx,
  WSANSPIoctl, RasGetEntryPropertiesW, DsGetSiteNameW answer as NT without the feature; credui stub
  CredUIPromptForCredentialsW (ERROR_CANCELLED), CredUIConfirmCredentialsW.
- GDI+: gdiplus.dll is now a port of Wine 9.0's GDI+ (LGPL, third_party/wine-gdiplus) instead of the stub; PolyDraw
  falls back to lines/beziers (98's GDI32: error 120); font_cs set up with InitializeCriticalSection (98 hung on Wine's
  NT-layout static initialiser); %WINDIR%\GDIPDBG.TXT, when present, receives Wine's debug messages. KEXSETUP keeps a
  Microsoft gdiplus.dll the user installed (also at uninstall). Office 2007 installs and runs the same with both.
- Crash log: C++ throw lines list the return addresses along the EBP chain.
Open: Outlook's startup wizard cannot create its data file ("This information service has not been configured");
OneNote says it cannot find the documents folder or it is read-only; InfoPath needs Internet Explorer 6 or 7; Groove
shows no window. Explorer crashed once (EIP 0) while a hung 9x-mode Word closed - not seen with the rules.

## Chromium sandbox work (M5, in build 201, off by default) - real tokens and access checks (S1)

Off by default: HKLM\Software\KernelEx\KexNG SandboxEnforce=1 turns it on. With it off nothing below runs.
- Baseline (probes/sbxprobe.c, 24 escape attempts, each in its own child): on build 188 a child set up like a Chromium
  renderer (CreateRestrictedToken with the NULL SID as restricting SID, untrusted integrity, CreateProcessAsUser, lockdown
  job) could do everything a plain child can: the token and job calls said "success" and enforced nothing. Attack 14
  (DPMI int 31h from flat 32-bit code) stops Windows 98 itself (any program can do it; nothing to do with kexnt).
- token_ext.c (new): tokens are kernel handles (an unnamed event) whose contents live in a shared table
  (KXTOKEN_TABLE / KXTOKEN_LOCK): user and group attributes (enabled / deny-only), restricting SIDs, privileges,
  integrity level, default DACL, primary/impersonation. Process primary tokens (set by CreateProcessAsUser or inherited
  from a restricted parent - the child starts suspended until it is registered), thread impersonation tokens
  (SetThreadToken also on another process's thread, ImpersonateLoggedOnUser, ImpersonateSelf, RevertToSelf,
  NtSetInformationThread class 5). NT's access check from the documentation: generic mapping, owner rights (OWNER
  RIGHTS ACE), ordered allow/deny ACEs with deny-only SIDs, second pass over restricting SIDs (write rights only for
  WRITE_RESTRICTED), mandatory label (default medium, no-write-up), MAXIMUM_ALLOWED, AccessCheck's 1309/1798 rules.
- What is checked, only in a process whose primary or impersonation token is not the full default token: OpenProcess
  (target = its token's default DACL + integrity label), named events/mutexes/semaphores/sections (the creator's
  descriptor or default DACL; Create* of an existing name = an open), CreateFile/DeleteFile/MoveFileEx/
  CreateDirectory/FindFirstFileEx/GetFileAttributesEx, registry opens/creates/deletes (Win32 and Nt*), sockets
  (socket by ordinal and by name, WSASocket), CreateProcess (execute access on the image). Files and keys have no ACLs on
  Windows 98: one fixed descriptor (SYSTEM, Administrators, Users full access, medium label) - the one 98 user's real
  rights, so a full token is unaffected and restricted / low tokens are refused as on NT.
- New routed exports: OpenProcessToken, DuplicateToken(Ex), CreateRestrictedToken, CheckTokenMembership, AccessCheck,
  AdjustTokenPrivileges, Create/Open Event/Mutex/Semaphore A/W, RegOpenKey(Ex)/RegCreateKey(Ex)/RegDeleteKey A/W,
  socket (by name). With SandboxEnforce=0 each hands the call to the implementation the program had before.
- Not an isolation boundary yet: the table is shared memory every process can write, and the 98 kernel paths below
  kexnt (VxD calls, int 21h, shared arena) are not covered; that is M5 S3/S4 (KXSBX.VXD).
- Results (VM 98d): probes/tokcheck.c 47/47 test vectors (enforce off: the old placeholder answers, 23/46);
  sbxprobe restricted child 11 refused (files, registry, OpenProcess/Read/WriteProcessMemory, CreateProcess,
  named event, VWIN32 device, sockets), plain child unchanged.

## Chromium sandbox work (M5, continued) - window stations and desktops (S5a), the first mitigations (S6)

All behind KexNG\SandboxEnforce=1 (default 0 = previous answers).
- token_ext.c S5a: window stations and desktops are kexnt objects (kernel handle + shared record: name, kind, parent
  window station, DACL, integrity label). WinSta0 / WinSta0\Default = the one screen. CreateWindowStation (unnamed ->
  "Service-0x0-<id>$"), CreateDesktop (in the process's window station), OpenDesktop, Get/SetProcessWindowStation,
  GetThreadDesktop, SetThreadDesktop (only the current desktop), Close*, GetUserObjectInformation (name, type, flags,
  heap, IO), Get/SetUserObjectSecurity, GetSecurityInfo / SetSecurityInfo for these and for named kernel objects.
  CreateProcess records the desktop of STARTUPINFO.lpDesktop for the child. What a desktop guarantees (no reaching
  windows, hooks, clipboard, atoms across desktops) is S5b - until then an alternate desktop is a name and a descriptor.
  These USER32 names moved out of the generated pass-through guards (data/user32_guard.txt, guard_gen.c regenerated).
- Token fixes found with Chromium 159: the full token holds an elevated administrator's privileges (SeChangeNotify,
  SeImpersonate, SeCreateGlobal enabled) - base::win::AccessToken refuses a token without any; SeDebugPrivilege enabled
  opens any process, SeSecurityPrivilege enabled gives the SACL. More GetTokenInformation classes (13, 15, 17, 19, 39-47).
  Token objects whose process ended without CloseHandle are forgotten at its exit (its own handle table counted) and an
  entry for a reused object address is dropped when a new object appears there (a stale entry made a new token look
  like a desktop). Process / thread ids are reused on Windows 98 (they are database addresses): each entry also stores the
  process's environment block (PDB+40h) / the thread's stack base, and a process or thread that starts with the id of an
  earlier, killed one drops that entry at kexnt's attach (measured: after a killed sandboxed Chromium, kextest got its
  restricted token, could not even create its log - 55 failures; now 853/0).
- KEXSETUP: kexver profiles have contents=KEXVER, which made EVERY kexver export the profile's default, also
  OpenProcessToken / CreateProcessAsUserA/W meant only for WIN98VER (a process handle as the token; CreateProcessAsUser
  bypassing kexnt). Measured in Chromium 159 (WIN10_21H2): KernelEx's DuplicateTokenEx stub returned that same handle
  and the broker closed it twice (scoped_handle_verifier.cc:117). The other kexver profiles now name kexnt for these three.
- sysdll_ext.c AddMandatoryAce (documented layout, type 0x11) - Chromium labels the alternate desktop with the target's
  integrity level and refused every sandboxed launch without it (ResultCode 50, found with KexNG\HwBreak).
- mitig_ext.c (new): SetProcessMitigationPolicy accepts only what kexnt enforces - ProcessStrictHandleCheckPolicy
  (invalid handle in CloseHandle / DuplicateHandle raises STATUS_INVALID_HANDLE); everything else stays refused
  (ERROR_NOT_SUPPORTED) and GetProcessMitigationPolicy reports what is in force.
- Diagnostics: KEXCRASH notes for failed CloseHandle (with the last closes of that value and token_ext's history), every
  refusal in token_ext, SetSecurityInfo calls.
- State: Chromium 159 without --no-sandbox starts, the broker launches sandboxed utilities (audio service); the audio
  service CHECKs ProcessDynamicCodePolicy (ACG), which Windows 98 cannot provide (no NX: every writable page executes).
- Arbitrary Code Guard (ProcessDynamicCodePolicy, ProhibitDynamicCode) - API LEVEL ONLY, decided with the project owner.
  Chromium CHECKs this call in sandboxed utilities; refusing it kept the whole sandbox from running. Switch
  KexNG\SandboxACG (default 1 with SandboxEnforce=1; 0 = refused as before). In force, kexnt answers as NT does
  (ERROR_DYNAMIC_CODE_BLOCKED 1655 / STATUS_DYNAMIC_CODE_BLOCKED): executable VirtualAlloc / NtAllocateVirtualMemory;
  VirtualProtect / NtProtectVirtualMemory that makes memory executable, writable+executable, or makes code writable
  (an executable section of a loaded image, or a block this process made executable - Windows 98's VirtualQuery drops
  the execute bit, so mitig_ext.c remembers those blocks); MapViewOfFile FILE_MAP_EXECUTE / NtMapViewOfSection with an
  executable protection of a data section. It cannot be turned off again; AllowThreadOptOut and audit mode are refused.
  THE GAP, stated plainly: Windows 98 paging has no NX bit - code written into ordinary read/write memory still runs
  (probes/acgcheck.c records it as "RAN - not blocked"). ACG here closes the API routes, not the hardware one; DEP stays
  refused for the same reason. probes/acgcheck.c: the NT results above, the switch-off case and the gap.
- Sandboxed renderers start (found in order with KEXCRASH notes, KexNG\HwBreak and Chromium's sandbox source):
  - Reused ids, again: Windows 98 allocates deterministically, so a process started right after a killed one can get
    its id, environment block AND main-thread stack - the stamps did not tell them apart, and Chromium's browser got a
    killed sandboxed child's restricted token (every file and key denied, icu_util.cc:316). Entries now carry a
    "claimed" flag: what a parent sets up for a child it starts suspended waits for the child's kexnt attach; an entry
    already claimed when a process / thread with that id attaches is dropped. A child kexnt ends (TerminateProcess,
    job kill-on-close) loses its entries at once.
  - SBOX_ERROR_DISABLING_APPHELP (72): the broker clears pShimData (PEB+1E8h) of the suspended child with
    WriteProcessMemory; the PEB kexnt reports for such a child is its PEB-shaped record in the shared arena, where
    writes were refused. A write wholly inside that process's own record now goes there (chrome_ext.c kex_fpeb_write);
    other shared-arena writes stay refused (and are noted).
  - Named pipes (pipe_ext.c, kexnt's own) are protected like NT pipes: the descriptor of the first instance (its SA,
    else the creator token's default DACL), shared by further instances (which need FILE_CREATE_PIPE_INSTANCE);
    client opens are checked against it instead of the fixed file descriptor, which gave a restricted renderer
    read-only access to the mojo pipe it had just created (FATAL platform_channel.cc:112).
  - GetProcessHandleCount and NtQueryInformationProcess ProcessHandleCount (20) / ProcessHandleTable (58), from
    Windows 98's handle table (PDB+44h, value = index * 4): the target's handle closer needs them before it lowers its
    token; refusing ended every renderer with SBOX_FATAL_CLOSEHANDLES (7010). SandboxEnforce=0 keeps the refusal.
  - Diagnostics: callers of TerminateProcess of another process (who ends sandboxed children).
- State: renderers and the audio service now stop only at ProcessSignaturePolicy (8, MicrosoftSignedOnly), which
  Windows 98 cannot verify (no Authenticode with SHA-256 here). Measured with a VM-only build that accepted it without
  enforcing anything: sandboxed Chromium then ran 5 min, 21 renderers, no FATAL; 25 processes asked for the policy and
  the only image loaded after it was KernelEx's own api-ms-win-core-realtime-l1-1-1.dll.
- ProcessSignaturePolicy (MicrosoftSignedOnly) as a LOCATION RULE, decided with the project owner - NOT a signature
  check. Switch KexNG\SandboxSigPolicy (default 1 with SandboxEnforce=1; 0 = refused as before). In force, a new image
  may come only from the Windows, SYSTEM or KernelEx (InstallDir) folder, each without subfolders; anything else fails
  with ERROR_INVALID_IMAGE_HASH (577) / STATUS_INVALID_IMAGE_HASH (0xC0000428), NT's answer for an image without a
  Microsoft signature. Checked (mitig_ext.c): LoadLibrary(Ex)A/W and LdrLoadDll before the load (the file Windows 98's
  search order picks, then the static imports of it that are not loaded yet, read from the file: the 98 loader
  resolves those without kexnt), again after the load from the module's path as a backstop, and
  CreateFileMapping(SEC_IMAGE). Modules already loaded and data-file loads are not new images. It cannot be turned
  off again; StoreSignedOnly and the audit modes are refused. What it gives: a sandboxed process cannot load a DLL
  from anywhere it can write (sandbox tokens deny writes to those folders). What it does not: any file in those
  folders passes, whoever made it. probes/sigcheck.c (+ sigdll.c): the NT results, the import walk, the switch-off case.
- Creation attributes (procspawn_ext.c), measured with Chromium 159's broker: it passes no mitigation-policy attribute,
  but PROC_THREAD_ATTRIBUTE_JOB_LIST (0x2000D), CHILD_PROCESS_POLICY (0x2000E, value 1) and COMPONENT_FILTER (0x2001A,
  KTM). kexnt stored and ignored them, so sandboxed children were outside Chromium's job. With SandboxEnforce=1:
  the child starts suspended and joins every listed job before it runs (a failed join ends it; CreateProcess fails with
  that error, as on NT); a child given RESTRICTED / RESTRICTED_UNLESS_SECURE gets ERROR_CHILD_PROCESS_BLOCKED (367) from
  kexnt's CreateProcess* (token-table flag; routes below kexnt - WinExec / ShellExecute through Windows 98's own code,
  int 21h exec - are left to S3's KXSBX.VXD). KTM: Windows 98 has none, nothing to block. Ids: CreateProcessW reaches
  KernelEx's CreateProcessW, which calls kexnt's CreateProcessA - that already returns the NT-style id, so the record
  uses kex_pid_real. probes/childpol.c: 10 cases on, 6 with SandboxEnforce=0 (attributes ignored as before).
- Job limits (S5b, job_ext.c + uilimit_ext.c, SandboxEnforce=1). Measured: Chromium 159 gives every sandboxed process a
  job with KILL_ON_JOB_CLOSE | DIE_ON_UNHANDLED_EXCEPTION | ACTIVE_PROCESS (limit 1), UI restrictions 0xFF and a
  completion port. Before, only kill-on-close was enforced; the rest was accepted with no effect.
  - The shared job table (KXJOB_TABLE2) carries each member's job limits; a member reads its own entry.
  - Active process limit: AssignProcessToJobObject over the limit ends the process and fails with
    ERROR_NOT_ENOUGH_QUOTA (NT); a member's CreateProcess over the limit fails the same way. A member's child joins
    the job (table entry; the owner's kexnt adopts it for kill, lists, limits and messages) unless it breaks away
    (CREATE_BREAKAWAY_FROM_JOB with BREAKAWAY_OK - else ERROR_ACCESS_DENIED - or SILENT_BREAKAWAY_OK).
  - Completion port: JOB_OBJECT_MSG_NEW_PROCESS (also for members present when the port is set),
    ACTIVE_PROCESS_LIMIT, EXIT_PROCESS / ABNORMAL_EXIT_PROCESS (exit code >= C0000000h) and ACTIVE_PROCESS_ZERO, posted
    by the owner (one waiting thread per owner process). Chromium's broker frees a sandboxed process's policy and job
    only on these messages.
  - UI restrictions, checked in kexnt's USER32 entry points (the guard): HANDLES - windows of processes outside the
    job are invalid handles for every USER32 function that takes a window first (list from the MinGW headers),
    FindWindow(Ex) / EnumWindows / EnumChildWindows / EnumDesktopWindows / EnumThreadWindows skip them, the desktop
    window stays usable, HWND_BROADCAST and BroadcastSystemMessage are refused; READ/WRITECLIPBOARD -
    GetClipboardData / SetClipboardData / EmptyClipboard fail; SYSTEMPARAMETERS - SPI_SET* actions fail;
    DISPLAYSETTINGS - ChangeDisplaySettings* returns DISP_CHANGE_FAILED; GLOBALATOMS - GlobalAddAtom & co. use the
    process's own atom table (now routed through kexnt; otherwise they call what was there before); DESKTOP -
    CreateDesktop / SwitchDesktop fail; EXITWINDOWS - ExitWindowsEx fails. Routes below kexnt (16-bit USER, VxD
    calls) are S3's.
  - DIE_ON_UNHANDLED_EXCEPTION: as NT, every member gets SEM_NOGPFAULTERRORBOX when its kexnt starts (measured:
    Windows 98 honours it for a Win32 program - the process ends instead of waiting behind the fault box), and when the
    program's own top-level filter declines, kexnt ends the process with the exception code.
  - Not enforced: memory limits (Chromium sets none here), CPU-rate and other limit classes (accepted, no effect, as
    before).
  - probes/jobui.c: 16 parent + 25 child checks on; 9 + 13 with SandboxEnforce=0 (nothing restricted). The probe takes
    the completion-port functions from kexnt.dll: the KernelEx resolver gives a Default-mode program Windows 98's stub.
- S2, NT entry routing (ntroute_ext.c, SandboxEnforce=1). Measured: Chromium's broker patches 11 of kexnt's Nt*
  entry points in every sandboxed child (file: NtCreateFile, NtOpenFile, NtQueryAttributesFile,
  NtQueryFullAttributesFile, NtSetInformationFile; process/thread/token opens) - the service-shaped gates of build 131,
  which Chromium 159 patches in its "relaxed" mode (its strict check wants the native 32-bit sysenter stub; the copy of
  kexnt's mov eax / mov edx / call edx gate it keeps as the original works anywhere). But kexnt's CreateFileW and
  GetFileAttributes never went through them, so no interception ever saw a call. Now, in a thread with a restricted
  token whose process has the gate patched (bytes no longer kexnt's own), a plain disk-file CreateFileW/A is made as
  NtCreateFile, GetFileAttributesW as NtQueryAttributesFile and GetFileAttributesExW as NtQueryFullAttributesFile
  through those entry points; the interceptor calls kexnt's original (a per-thread flag keeps it from routing again)
  and, when that is denied, asks the broker. kexnt's NtQuery(Full)AttributesFile and GetFileAttributes now check
  FILE_READ_ATTRIBUTES for the caller's token as NT's kernel does (GetFileAttributesW had no check). Measured with
  sandboxed Chromium 159: renderer file opens and attribute queries go through the patched entry points (reads
  succeed, appends to debug.log are denied: C0000022); the broker granting an access is not observed - Chromium 159's
  only file rule is read-only *.pdb next to chrome.exe (non-official builds), which renderers do not open in normal
  use. Windows 98's GetFileAttributesW/GetFullPathNameW are stubs: paths go through the ANSI functions. Also measured:
  sysenter in a Win32 program on Windows 98 raises C0000005 at the instruction; a vectored-handler round trip costs
  ~3 us (not used yet - the native stub shape is not needed while Chromium patches in relaxed mode).
- S2, the rest: OpenProcess (NtOpenProcess), OpenThread (NtOpenThread - kexnt now owns OpenThread and judges a
  thread by its owner process's descriptor with the thread rights mapped to the process rights of the same kind),
  OpenProcessToken / OpenThreadToken (NtOpen*TokenEx) and RegOpenKeyExA/W / RegCreateKeyExA/W below a predefined root or
  a key kexnt's NtOpenKey made (NtOpenKey / NtCreateKey) take the same route. kexnt's own Nt functions that are built
  from routed Win32 calls (NtCreateFile, NtOpenFile, NtOpenProcess, NtOpenThread) hold the route flag while they run, so
  a program calling a patched Nt entry point directly is intercepted once, not twice. probes/ntroute.c plays the broker
  inside one process (patches 7 gates as Chromium does, grants its own process and thread): 24/24 with SandboxEnforce=1
  (each Win32 call arrives once; the broker's grant reaches the caller; direct calls intercepted once; nothing after
  RevertToSelf), 19/19 with 0 (nothing intercepted). Sandboxed Chromium 159 (6 min, 17 processes, no FATAL, no crash
  report): 98 NtOpenProcessTokenEx and 27 NtOpenThreadTokenEx calls arrive at its interceptions besides the file ones.
- S3, KXSBX.VXD (vxd_sbx/kxsbx.c, dynamic VxD, Open Watcom like KEXALIAS): kexnt's verdict in ring 0, for the
  processes registered with it only. kexnt registers a process (sbxvxd_ext.c) once its primary token is restricted
  and no thread of it impersonates any more (at process start, or at the RevertToSelf that ends Chromium's LowerToken);
  the rules come from kexnt's fixed file and key descriptors for that token: reads denied -> reads only in SYSTEM,
  KernelEx (with subfolders), FONTS, the files directly in the Windows folder (what the Windows 98 loader needs) and
  the program's own install folder (Windows 98's KERNEL32 reopens the file of a DLL already loaded when it is asked
  for again - measured with chrome.dll; NT never does); writes denied -> writes only to KernelEx's log files
  (KEX*.LOG beside KEXCRASH_<program>.LOG); registry writes denied likewise. Registry READS are not refused in ring 0
  for kexnt's registrations: KERNEL32 and kexnt's NT layer read the registry inside the process for the program (NT's
  kernel does that outside it), ring 0 cannot tell those reads from the program's own, and sandboxed Chromium died
  when they were refused (measured); they stay checked where the program asks (layer 1). HKEY_DYN_DATA (Windows 98's
  performance counters behind kexnt's NT system information) is always readable. A
  registration cannot be loosened (a second one is refused), ends with the process (DESTROY_PROCESS) and is inherited
  by the process's children (CREATE_PROCESS). The hooks are installed with the first registration:
  - IFSMgr file-system API hook: every path operation (open, create, delete, rename, attributes, directories, search)
    of every Win32 or DOS caller in a registered process, also int 21h through VxDCall0(Int21Dispatch) and direct disk
    access (IFSFN_DASDIO: int 21h 7305h, int 25h/26h) and the block-device IOCTLs (440Dh ...). Removed with the last
    registration.
  - VMM's registry services (_RegOpenKey ... _RegSetValueEx, Hook_Device_Service): refused only when the call came from
    a Win32 program - its return address lies in one of VMM's Win32 service stubs (VMM's DDB Win32 table, 15h-byte
    stubs, measured). VxDs read the registry in the program's thread too (VCOMM's port aliases); refusing them can leave
    the VxD waiting for good (measured: Windows froze), so they always pass.
  - int 31h: Windows 98's IDT entry 31h is a 16-bit trap gate to the system VM's PM vector (0147:8929, measured), so a
    32-bit caller pushes only a 16-bit IP and can never be returned to (sbxprobe A14 hangs all of Windows). While
    something is registered the vector points at a VMM callback (Set_PM_Int_Vector / Allocate_PM_Call_Back): 16-bit
    callers (Windows' own 16-bit code working for the program, measured in every registered process) continue to the
    previous vector; a 32-bit caller in a registered process is resumed in its kexnt's end routine (TerminateProcess,
    0xC0000005). Restored with the last registration.
  - Directed_Sys_Control (W32_DEVICEIOCONTROL to VxDs other than KEXALIAS / KXSBX) and the V86 int 13h/25h/26h/21h
    chains. Measured: DeviceIoControl to VWIN32 itself reaches neither (VWIN32 handles it; its disk functions arrive
    at the file-system hook as DASDIO).
  - Windows 98's Unhook_Device_Service refused all Hook_Device_Service hooks (carry, measured), and hooking again over
    one still in place made it call itself (Windows froze). So the registry, Directed_Sys_Control and V86 hooks stay
    once installed; with nothing registered each compares one counter and passes the call on.
  The VxD knows processes by VWIN32_GetCurrentProcessHandle (service 0Dh); CREATE_PROCESS / DESTROY_PROCESS name them
  by their Win32 id. Measured: handle XOR id is one value per boot; it is taken at the first registration (which carries
  the caller's id) and checked at every later one (a mismatch is refused). Switches: KexNG\NoSbxVxd=1 (no registration),
  KexNG\SbxVxdAudit=1 (verdicts logged, nothing refused). probes/sbxvxd.c: 54/54 (audit and enforcing children,
  grandchild inheritance, int 21h, absolute disk read, registry, int 31h, unregistered processes unaffected, hooks
  removed afterwards). Sandboxed Chromium 159 with KXSBX enforcing: 6 min, 15 processes, 24 registrations, no FATAL,
  no crash report; refused in ring 0: attribute queries of C:\, Explorer-key registry creates, a write-open of
  SYSTEM.INI. sbxprobe with every layer (restricted child): 13 attacks denied (A01-A09, A13, A19, A20, A24); A14 now
  ends the sandboxed process with C0000005 instead of hanging Windows.
- S4, shared-arena isolation spike: NO-GO (the outcome the plan defined for this gate). Windows 98 keeps one set of
  page tables for 80000000h-BFFFFFFFh in every memory context, and VMM's documented page services change that shared
  entry, i.e. for all processes; a read-only shared arena for one context needs private page directories edited
  behind VMM's back, which this milestone's rules exclude (documented services only). Measured as well
  (probes/arenawr.c): every thread's KERNEL32 thread database (fs:[18h]) lies in the shared arena and KERNEL32 writes it
  on SetLastError (every call that sets a last error), and an accepted write fault costs about 1.2 us before any
  judging. Neither would S4 reach the other Windows 9x routes: 16-bit code (sbxprobe A15: through KERNEL32's thunks a
  process can load 16-bit DLLs and build its own code selectors; its int 31h then comes from 16-bit code, which is
  indistinguishable from USER32/GDI32's own thunking) and port I/O (A16; the system VM's I/O permission map is shared).
  So the M5 sandbox is ENFORCED - every rule Chromium sets is applied by kexnt and, below it, by KXSBX for files,
  registry writes, DOS disk access and DPMI from 32-bit code - but it is NOT an isolation boundary against an exploit
  written for Windows 9x (A10-A12 shared arena, A15 16-bit code, A16 ports, A22 no NX). Mitigations: Chromium 159
  asks for strict handle checks, dynamic code (API level) and signed-only (folder rule) - all three in force; ASLR and
  win32k lockdown are never requested here and keep the honest refusal.
- S7, release gate (after merging main b196 into chrome): three 30-minute sessions of sandboxed Chromium 159 (recorded
  flags minus --no-sandbox, KXSBX enforcing): 17 / 16 / 18 processes at the end, no FATAL, no crash report, 28 / 24 / 30
  processes registered; ring 0 refused only attribute queries of C:\, Explorer-key registry creates and a write-open
  of SYSTEM.INI. kextest 859/0; tokcheck 52, deskcheck 19, acgcheck 26, sigcheck 28, childpol 10, jobui 16+25,
  ntroute 24, sbxvxd 53 - all passed; Chromium with the recorded flags (--no-sandbox, nothing registered): 18
  processes, no FATAL. Not available: a build of Chromium's own sbox_integration_tests for this Chromium. Still the
  owner's step: the VMware VM. The sandbox stays OFF by default (SandboxEnforce=0) - it is enforcement, not an
  isolation boundary (S4).

## Build 188 - Chromium's COM apartment check answered by kexnt (component updater)

- base::win::GetComApartmentTypeForThread (base/win/com_init_util.cc) reads NT's TEB->ReservedForOle itself
  (CHROME.DLL+ad55bd0: mov eax,fs:[18h]; mov eax,[eax+0F80h]; ...; mov ecx,[eax+0Ch]). On 98 TIB+0F80h is other
  kernel-heap memory (probes/teb0f80.c), so the component updater's CheckIsMta (delivery optimization / BITS downloaders)
  failed its CHECK or faulted reading [garbage+0Ch]: the browser died ~80-100 s after start without
  --disable-component-update (the user's "crash on YouTube" was this, at CHROME.DLL+ad55be3 reading 00000010).
- tebole_ext.c (approved by the project owner): no program code is written. Modules of 32 MB or more that load through
  kexnt's LoadLibrary are looked up in HKLM\Software\KernelEx\KexNG\TebOle ("<TimeDateStamp>_<SizeOfImage>" =
  REG_BINARY RVAs, 0 = none); on a miss a below-normal thread reads the module FILE once for the byte pattern
  (chrome.dll 285 MB: 58 s in VM 98d) and stores the result. With a site: DR3 = the function, execute breakpoint, in
  every thread (existing ones once by a helper thread: suspend, Get/SetThreadContext, resume; new ones in
  kex_CreateThread, created suspended and armed before they run). The vectored handler answers with kex_com_apartment
  (kex_CoGetApartmentType: STA/MAINSTA 1, explicit MTA 2, implicit MTA or no COM 0 - NT's NULL OleTlsData) and returns
  to the caller. The bytes at a cached RVA are compared before use.
- Why not a code patch: Windows 98's VirtualProtect blue-screened on chrome.dll's .text (fatal exception 0D,
  KERNEL32+13DB), and kex_bigsec_protect's VMM page bits do not make module pages writable.
- KexNG\TebOleRedirect=0 turns it off. A/B (Chromium 159, no --disable-component-update): on = 6 min, no crash, check
  answered MTA (caller CHROME.DLL+97585e7), components installed; off = CHECK at ~90 s. Recorded-flag run 10 min with
  the breakpoint in 32 processes: no crash; kextest 853/0. Conflicts: a debugger or the HwBreak diagnostic using DR3.

## Build 187 - Processes that hang while exiting; pipe ends with error 8; Chromium's component updater

- SRW lock wanted by the last thread of an exiting process (sync_ext.c srw_exiting_alone): Windows 98's ExitProcess
  ends every other thread first, then runs DLL_PROCESS_DETACH; a detach that acquired an SRW lock held by one of the
  ended threads parked forever (Chromium browser/renderer, acquire from CHROME.DLL+71a4151). With PDB+20h terminating
  and PDB+2Ch (threads) = 1 the lock is taken over and detach goes on (NT never waits on a lock abandoned at exit).
  KexNG\SrwExitTake=0 = old. probes/exitdet.c modes 9 (exclusive) / s (shared): hang with 0, exit with 1.
- CreateThread in a terminating process (yield_ext.c kex_CreateThread): Windows 98 creates the thread but never runs
  it; a detach waiting for it hangs (Chromium renderer ended by the browser stayed with 2 threads waiting in
  chrome.dll). Refused like NT (STATUS_PROCESS_IS_TERMINATING -> error 5) with a crash-log note.
  KexNG\ExitNoNewThreads=0 = old. exitdet.c mode c: hang with 0, exit with 1.
- Kernel object lookup (chrome_ext.c k32_object): 40h readable bytes were required for every type; an event object at
  the end of the committed kernel heap failed although Windows' lookup returned it, so a pipe end (98 event) could not
  be created: CreateNamedPipe / client open error 8 -> Chromium browser FATAL platform_channel.cc:71. Process and
  thread databases keep 40h, every other type needs the 4-byte header. KexNG\K32ObjCheck40=1 = old.
  probes/pipeev.c (4000 pipes while the kernel heap grows): 248 failures old, 0 new. pipe_ext.c failure notes now give
  the CreateEvent error and why the lookup failed.
- (Answered in build 188, see there.) Chromium's component updater (without --disable-component-update) dies ~80 s after start at
  delivery_optimization_downloader_win.cc:489 CHECK GetComApartmentTypeForThread() == MTA. base/win/com_init_util.cc
  reads NT's TEB->ReservedForOle directly (CHROME.DLL+ad55bd3: mov eax,fs:[18h]; mov eax,[eax+0F80h]); on 98 TIB+0F80h
  is other kernel-heap memory (probes/teb0f80.c: 0, stray pointers, uncommitted pages; never changed by COM). No API
  is involved and the memory is not kexnt's; rewriting chrome.dll would be browser patching. The BITS fallback has the
  same CHECK. Users: keep --disable-component-update, or --component-updater=disable-background-downloads (plain URL
  fetcher: components download and install, 8-minute runs without a crash).
Results (VM 98d, Chromium 159): component-updater runs with disable-background-downloads 4 x 8 min, recorded-flag runs
2 x 10 min (12+ processes): no crash, nothing left after closing; kextest 853/0.

## Build 186 - TLS 1.2/1.3 for modern programs (KEXSCHAN.DLL), a real WinHTTP, select() after WSAEventSelect

Windows 98's SChannel speaks SSL 3.0/TLS 1.0, so programs written for Windows 7-11 that use SSPI (WinHTTP, .NET
SslStream/HttpWebRequest, libcurl's schannel backend, ...) could not reach today's servers. Porting Windows 7's
SChannel was rejected (it runs inside LSASS through kernel calls 98 lacks, and would mean shipping Microsoft DLLs).
- **KEXSCHAN.DLL** (`schannel/kexschan.c`, SYSTEM): an SSPI security package with the SChannel interface - names
  "Microsoft Unified Security Protocol Provider" / "Schannel" / "Default TLS SSP", AcquireCredentialsHandle (SCHANNEL_CRED
  v1-4 and SCH_CREDENTIALS v5, grbitEnabledProtocols / grbitDisabledProtocols), InitializeSecurityContext (SNI, ALPN
  from SECBUFFER_APPLICATION_PROTOCOLS, SECBUFFER_EXTRA / SECBUFFER_MISSING, ISC_REQ_ALLOCATE_MEMORY, ISC_RET flags =
  the request as SChannel answers - curl compares them), EncryptMessage/DecryptMessage (one record per call, in place),
  QueryContextAttributes (STREAM_SIZES, CONNECTION_INFO, CIPHER_INFO, KEY_INFO, REMOTE_CERT_CONTEXT with the chain in
  its store, APPLICATION_PROTOCOL, ISSUER_LIST_EX, SIZES, PACKAGE_INFO), ApplyControlToken(SCHANNEL_SHUTDOWN) ->
  close_notify, FreeContextBuffer (buffers tagged 'KXSB'), InitSecurityInterfaceA/W tables. TLS by mbedTLS 3.6.8 LTS
  (Apache-2.0, `third_party/mbedtls`, config `schannel/kexschan_config.h`: client only, TLS 1.2 + 1.3, ECDHE/DHE/RSA,
  AES-GCM/CCM/CBC, ChaCha20-Poly1305, no SSE/AES-NI). Entropy CryptGenRandom; gmtime/time/vsnprintf_s glue for 98's
  MSVCRT. Only whole TLS records reach mbedTLS, so SEC_E_INCOMPLETE_MESSAGE never leaves half a record inside it.
- **Certificates**: the chain is verified against the ROOT store read through CRYPT32 (KEXSETUP's Mozilla roots),
  host name checked; SChannel's errors (SEC_E_UNTRUSTED_ROOT, _CERT_EXPIRED, _WRONG_PRINCIPAL, _CERT_WRONG_USAGE);
  SCH_CRED_MANUAL_CRED_VALIDATION / ISC_REQ_MANUAL_CRED_VALIDATION leave it to the caller; SCH_CRED_NO_SERVERNAME_CHECK.
  The ROOT list is re-read when the store's count changes (an old list is never freed: contexts may point at it).
- **Revocation** (`schannel/revoke.c`; SCH_CRED_REVOCATION_CHECK_END_CERT/_CHAIN/_CHAIN_EXCLUDE_ROOT, libcurl's
  default): OCSP (POST, SHA-1 CertID; response signed by the issuer or a delegated OCSP-signing certificate it issued;
  serial, thisUpdate/nextUpdate checked) else the CRL of the CRL distribution point (own DER reader: mbedTLS refuses
  every CRL with a critical extension, and Let's Encrypt / Google partitioned CRLs mark the Issuing Distribution Point
  critical; the IDP URL and user/CA scope are honoured; signature by the issuer, nextUpdate). Cached per process.
  CRYPT_E_REVOKED / CRYPT_E_REVOCATION_OFFLINE / CRYPT_E_NO_REVOCATION_CHECK, the last two ignorable with
  SCH_CRED_IGNORE_REVOCATION_OFFLINE / SCH_CRED_IGNORE_NO_REVOCATION_CHECK. Trust anchors are not revocation-checked.
- **Routing** (`sspi_ext.c`): kexnt publishes the SSPI names under SECUR32, SECURITY and SSPICLI (new stub DLLs
  security.dll/sspicli.dll so .NET's `security.dll` P/Invokes load). TLS package names and handles with dwUpper 'KXSL'
  go to KEXSCHAN (loaded from SYSTEM by full path); everything else to Windows 98's SECUR32 (ANSI; EncryptMessage ->
  SealMessage). Windows 98 programs keep Windows 98's SChannel (gate): proven with TLSPROBE built as subsystem 4.0 ->
  InitSecurityInterfaceA = SECUR32's own table.
- **WinHTTP** (`winhttp/winhttp.c`, replaces the stub that failed every call; installed from STUBS): sessions /
  connections / requests, sync and async (worker thread per request, status callbacks in WinHTTP's order), keep-alive
  pool per session, chunked / Content-Length / until-close bodies, redirects (policy + limit, 303/POST->GET), cookies,
  Basic auth, IE manual proxy for DEFAULT_PROXY/AUTOMATIC_PROXY, named proxies, CONNECT tunnels, bypass lists,
  SECURE_FAILURE flags and SECURITY_FLAG_IGNORE_* (KexSchanVerifyResult), CrackUrl/CreateUrl/time functions.
  WPAD/PAC answered as "not found"; no NTLM/Negotiate/Digest, HTTP/2, WebSockets, decompression, client certificates.
- **select() after WSAEventSelect** (`sock_ext.c`; probes/evsel.c): Windows 98's select() never again reports a socket
  writable (readable) once WSAEnumNetworkEvents reported FD_WRITE/FD_CONNECT (FD_READ) - connect done, FIONREAD 301,
  peer closed: select() still 0. libcurl does that round and then asks select() whether the connect finished: Mojang's
  Minecraft.exe (libcurl 7.71.1) connected and waited forever. For sockets that went through WSAEventSelect,
  select()/WSAPoll now also look at FIONREAD / recv(MSG_PEEK) (non-blocking only) / getpeername / SO_ERROR. Events stay
  98's (fresh data after a drain is signaled: mode 7, 12 MB in 1.2 s). New WS2_32 ordinal routes select (18),
  closesocket (3), ioctlsocket (10) - Microsoft-built programs import WS2_32 by number.
- **CertGetCertificateChain** (`sspi_ext.c`): Windows 98's chain engine builds a current server chain but marks every
  element CERT_TRUST_IS_NOT_SIGNATURE_VALID (no ECDSA, no SHA-256), so .NET's SslStream refused every site. For modern
  programs such elements are verified again by KEXSCHAN (KexSchanCheckSignature) against the next element's key (a root
  against itself); the flag is cleared only when the signature verifies. Everything else the engine found stays.
- **InitializeCriticalSectionEx** refused flag bits outside the documented five; NT refuses only reserved top-byte bits.
  libcurl 8 passes 1 -> lock never initialised -> KernelEx's critical-section check faulted (curl 8.24 crashed).
Results: TLSPROBE (TLS 1.3 + ALPN h2: Google, GitHub, Microsoft, Cloudflare, Mojang, Wikipedia, NuGet; TLS 1.2 only;
badssl expired/self-signed/untrusted/wrong-host = SChannel codes; 7-byte feeding; ANSI); WHTTP sync + async (chunked,
281 KB, http->https, 3 redirects, keep-alive, POST, cookies, Basic, proxy CONNECT/absolute URI/bypass, SECURE_FAILURE
0x8/0x20, ignore flags); curl 8.24.0 (Schannel only, llvm-mingw UCRT) default revocation mode on 7 sites, revoked.badssl
= CRYPT_E_REVOKED; Mojang Minecraft.exe downloads jre-x86 + launcher.jar (197 files, 8 TLS connections, 72 s) and
Minecraft Launcher 1.6.93 (Java) opens. .NET 4.8 (run2, offline installer on this build) tls48.cs 12/12:
HttpWebRequest, WebClient, SslStream TLS 1.2 and 1.3, redirects, expired/wrong-host refused, accepting callback; .NET 4
suites CORE20/NET35/NET40/SOCKIOCP/WCF/WINFORMS/WPF/XPS unchanged (all pass). kextest 853/0 (849 + the new
security.dll/sspicli.dll stub checks). Windows 98 programs: TLSPROBE built as subsystem 4.0 gets SECUR32's own table.

## Build 185 - TerminateProcess(self) while the process is already exiting

- Windows 98 answers TerminateProcess(self) and ExitThread with an access violation once the process is inside
  ExitProcess (PDB98 Flags +0x20, fTerminating 0x10000000). Chromium after an abort() (seen with SoftGPU's Mesa 23.1
  llvmpipe: LLVM 18 "Instruction Combining did not reach a fixpoint" is fatal there): ExitProcess(3) -> chrome.dll's
  DLL_PROCESS_DETACH faults on purpose -> crashpad's unhandled-exception filter -> TerminateProcess(self, 0xFFFF7001)
  -> access violation -> filter again, forever. The process keeps one thread, TerminateProcess from another process
  returns TRUE without ending it, Windows cannot shut down, and its console (WINOLDAP) breaks every DOS box.
- probes/exitdet.c (modes 1-8): the same on plain 98 (4.0 EXE, no kexnt) and under kexnt; ExitThread does the same;
  a filter that just returns (CONTINUE_SEARCH or EXECUTE_HANDLER) lets Windows finish the ExitProcess.
- kex_TerminateProcess (crashlog_ext.c): for the own process with fTerminating set it returns TRUE (error mode gets
  SEM_NOGPFAULTERRORBOX: the program asked to end, as on NT there is no fault box) and writes a crash-log note.
  KexNG\TermSelfExiting=0 = old behaviour.
Results: probe modes 1-3 end (switch 0: the loop again); Chromium with the user's GPU switches and Mesa 23.1 aborts in
Mesa, exits, and Windows restarts in 18 s (before: hung until reset); kextest 849/0.

## Build 184 - Java 9+ inside a program's own EXE, SetDllDirectory, aligned tiny heap blocks

- Embedded Java: a launcher that loads <app>\runtime\bin\server\jvm.dll and calls JNI_CreateJavaVM (jpackage, exe4j,
  WinRun4J...) has no jli.dll beside its EXE, so kexver's java9_process said no and Temurin 17's jvm.dll (rule
  *\JVM.DLL = WIN98VER) saw Windows 98: "fatal error: Unknown platform" (probe jembed.c). java9_process now also accepts
  a loaded jvm.dll with ..\..\lib\modules (decided once jvm.dll is loaded). Java's class library DLLs have no rule and
  still see Windows 98 (os.name "Windows 98") - JTest 12/12 that way, incl. Swing and HTTPS.
- SetDllDirectoryA/W, GetDllDirectoryA/W (sysinfo_ext.c): Default mode answered 120, so a jpackage-style launcher could
  not point the loader at runtime\bin and awt.dll failed (MSVCP140.dll not found). The folder goes to the front of the
  process's PATH (98's loader searches PATH); a later call replaces it, NULL/"" removes it (probe setdlldir.c).
- Tiny heap blocks: KernelEx's jemalloc heaps (HeapCreate) put 0-3 byte blocks in its 2/4-byte classes, most at 4 mod 8
  (probe heapalign2.c: 48/32/32 of 64); kexnt asks for 4 bytes instead (KernelEx's size footer then picks the 8-byte
  class): 0 of 64 misaligned; HeapSize of such a block says 4. Process heap unchanged (aligned since build 168).
- kextls.dll/kexnotls.dll linked -static-libgcc: a from-scratch build linked kextls.dll's TLS through
  libgcc_s_dw2-1.dll (kextest [TLS DLL] failed with 1157 on a clean build tree).
kextest 849/0.

## Build 183 - Minecraft launchers: root certificates, redirected standard handles, ReadFileEx on pipes

Tested: Prism Launcher 7.2 Legacy (Qt 5.15 + OpenSSL 1.1), ATLauncher 3.4 (Java 8 starter), Mojang's Minecraft.exe.
- Imports (commit 01d6d1d): IPHLPAPI ConvertInterface*, NetShareEnum, touch/message-filter/UpdateLayeredWindowIndirect,
  SHELL32 known-folder IDLists/NotifyIconGetRect/SHGetImageList, UxTheme stubs, MSVCRT _stat64; NCRYPT
  NCryptVerifySignature/NCryptTranslateHandle stubs (Java 8 sunmscapi.dll).
- Roots: Windows 98's ROOT store ends ~2001, Qt/OpenSSL reading it: "issuer certificate of a locally looked up
  certificate could not be found". KEXSETUP adds certs/cacert.pem (curl's extract of Mozilla's list, MPL 2.0; on the CD
  as SYSTEM\CACERT.PEM) through CRYPT32; SHA-1 thumbprints of the added ones go to <KernelEx>\ROOTSADD.LST, /u deletes
  exactly those. Measured: 113 added, 0 refused.
- Standard handles: Win98 CreateProcess blanks a STARTF_USESTDHANDLES slot that holds a kexnt pipe end (an event; it is
  still inherited under the same value) and SetStdHandle refuses it (5) - probes qpipe.c/qpchild.c. kexnt's
  CreateProcessA/W start such a child suspended and leave the values in mapping "KXSTD<pid>"; kexnt in the child keeps
  them (g_std) and answers GetStdHandle/SetStdHandle for those slots (pipe_ext.c). 9x children are not affected.
- ReadFileEx/WriteFileEx on pipe ends (Qt 5.15 QWindowsPipeReader): Win98's fail (5). Now an overlapped request on an
  internal OVERLAPPED; a waiter thread copies the result and QueueUserAPC's the completion routine to the caller's thread;
  CancelIoEx maps the program's OVERLAPPED. Result: Prism lists Java 7/8/11/17/21; HTTPS news, version list, ATLauncher
  packs load. Open: Mojang's bootstrap uses WinHTTP (stub here) and waits forever; needs WinHTTP + TLS 1.2. kextest 849/0.

## Build 182 - VerifyVersionInfo in Default mode for NT-built modules

Default mode hid VerifyVersionInfoA/W ("=none"); a program shipping Microsoft's app-local UCRT stops at
api-ms-win-core-kernel32-legacy-l1-1-1's forwarder to KERNEL32!VerifyVersionInfoW (KernelEx resolves forwarders with
the EXE's configuration): system-modal "is not available", the VM hung (Temurin 17 javac before its rule). Exposing a
truthful VerifyVersionInfo in Default mode had made MSI 2.0 take its NT path (build 149, 1601). Now: kexnt exports
VerifyVersionInfoA/W (ver98_ext.c; the comparison code moved from kexver.c to verinfo_impl.h, shared) answering for the
real system as WIN98VER does; KEXSETUP removes the two "=none" lines from DCFG1.names.98/.Me (/u restores them); and
kex_ntdll9x_gpa (both GetProcAddress paths) answers "not found" for them to a caller module with PE subsystem < 5.
Measured: VVI9X.EXE (4.0) sees neither; VVINT.EXE (6.0): >= 4.10 TRUE, >= 5.0 FALSE, platform NT FALSE; JDK 17's
klist.exe (no rule, Default mode) runs the JVM; msiexec /i on a classic MSI: Version9X = 410 (98 path, no 1601);
kextest 849/0. (A core.ini "names" entry pointing at KEXVER is impossible: DCFG1 is parsed before KEXVER is loaded.)

## Build 181 - /u schedules in-use API-set DLLs for deletion

apisets_remove() deleted the SYSTEM api-ms-win-*/stub DLLs with DeleteFileA only; the ones a running modern program had
loaded stayed ("cannot delete ... error 5", 7 files). Now they get NUL=<short path> in WININIT.INI like remove_file().
Measured: /u -> 7 "in use -> deleted at restart", no ERROR; after a real restart no api-ms-*.dll left in SYSTEM and
KEXNT/KEXVER gone; reinstall -> kextest 849/0. (Build 180's reinstall cancel covers these lines too.)

## Build 180 - reinstall after /u without a restart

Reported by the KEXMSI session (build 176): KEXSETUP /u schedules in-use files in WININIT.INI - NUL=KEXNT.DLL,
NUL=KEXVER.DLL, and KERNELEX.DLL=KERNEL~1.NEW (KernelEx's original, 1 MB shared heap); a reinstall before the restart
found the same files and skipped them, and the next boot deleted KEXNT/KEXVER (every modern program: CreateProcess
error 31) and put back the 1 MB core (only ~17 of the version profiles fit). kexsetup.c wininit_cancel_delete() removes
a pending NUL=<file> or <file>=<staged> line for every file install_file() puts in place, and core_heap() does the same
when KERNELEX.DLL is already patched. Measured: /u -> three lines; reinstall -> [rename] empty, log "kept ... cancelled";
after reboot KEXNT.DLL/KEXVER.DLL present, kextest 849/0. Still open: /u cannot remove 7 in-use api-ms-win-core DLLs in
SYSTEM ("cannot delete ... error 5") and does not schedule them.

## Build 179 - critical sections with NT's static initializer

User report: Basilisk on x.com, "BASILISK caused an invalid page fault in module KEXBASES.DLL at 0167:bfa41cbe".
KEXCRASH: XUL.DLL+16684e0 calls EnterCriticalSection on a section in xul's data that was never initialized - file
bytes FF FF FF FF FF FF FF FF 00.. = NT's static initializer (DebugInfo -1, LockCount -1, rest 0), a free lock on NT -
and then tests a one-time-init flag. KernelEx's EnterCriticalSection (KEXBASES+1c70) checks for Windows 98's type
byte 4 and raises STATUS_ACCESS_VIOLATION for anything else. ntcs_ext.c: Enter/TryEnter turn a section with exactly
that pattern into a Windows 98 one (InitializeCriticalSection) at its first use, once, under a spin lock; a KEXCRASH
note names it. Probe csstatic.c (crashed at KEXBASES+1cbe like Basilisk; now Enter/TryEnter ok, two threads x 200000
= 400000). kextest 849/0.

## Build 178 - Winsock error texts; stub list robust against comments (Chromium's network service with NetLog)

1. Makefile: the stub list now ignores a comment after a stubs.txt line (awk strips '#...' before counting fields).
   Build 177 fixed the missing bcryptprimitives.dll by moving that comment to its own line; this keeps a later trailing
   comment from hiding a stub again. CD: 36 stubs, KEXSETUP 0 errors.
2. fmtmsg_ext.c: Windows 98's system message table has no text for Winsock errors 10004-11999 - FormatMessage
   (FROM_SYSTEM) fails with 317 (probes/fmwsa.c); NT has text for all of them. With NetLog capture on (--log-net-log,
   chrome://net-export) Chromium formats a failed host lookup with FormatMessageW(ALLOCATE_BUFFER | FROM_SYSTEM) and
   builds a string_view from the buffer without a NULL check (net/dns/host_resolver_system_task.cc): a libc++
   hardening assertion -> abort() (CHROME.DLL+712e0f3, the SIGABRT handler) -> the network service died on every failed
   lookup. kexnt supplies its own short text (description and symbolic name). KexNG\WsaMessages=0 = old. A/B, NetLog on,
   a name that cannot resolve: off 4 aborts, on 0. Without NetLog Chromium never formats the text (0 aborts either way).
Also measured (no code change): YouTube plays (AV1 480p + Opus through Media Source; a 25 fps music video 150 s without
an error); "Big Buck Bunny 60fps 4K" stops with YouTube's "Something went wrong" after ~27 s although every video request
succeeds - a local Media Source page with the same codecs (AV1 + Opus, separate buffers, appended during playback) plays
90 s cleanly, so that stop is decided in YouTube's player (heavy frame drops at 60 fps on the test VM are the suspect).
kextest 849/0.
## Build 177 - bcryptprimitives.dll stub back on the CD

Build 173's stubs.txt change put a comment after the fields of the bcryptprimitives line; the Makefile selects stub DLLs
with awk NF==3, so the stub was neither built nor put in STUBS (35 instead of 36) in builds 173, 175 and 176 - KEXSETUP:
"cannot copy C:\KEXTEST\bcryptprimitives.dll (error 2)" (found by the Chromium session). The comment is on its own
line again.

## Build 176 - KEXMSI: double-clicked .msi packages Windows Installer 2.0 cannot install

User decision: only packages that need it may take a new path; packages that work with Windows 98's Windows Installer 2.0
must not be affected. KEXSETUP saves the .msi Open command (HKLM\Software\KernelEx\KexNG MsiOpenCmd, normally
`"...\msiexec.exe" /i "%1" %*`) and points the verb at `KERNELEX\KEXMSI.EXE "%1"` (only the Open verb; /u restores it
while it still points at KEXMSI). KEXMSI (tests/kexmsi.c, Windows program built for NT 5.0, rule
`*\KERNELEX\KEXMSI.EXE = WIN10_21H2`) calls kexnt's new export KexNG_MsiCheck (msicompat_ext.c):
0 = Windows Installer 2.0 handles it -> the saved command runs unchanged (%1/%L = package, %* = nothing);
1 version-4 compound file, 2 summary asks for > 2.0, 3 downlevel "system32" folders, 4 a LaunchCondition that FAILS on
Windows 98 -> KEXMSI installs it itself: MsiSetInternalUI(FULL) + MsiInstallProductW, where msicompat converts it and
the launch-condition values follow KEXMSI's Windows 10 profile (603, as Windows Installer 5 reports).
Case 4 is decided by Windows 98's own installer: each LaunchCondition mentioning VersionNT is evaluated in a session of
the package (MsiOpenPackage + MsiEvaluateCondition, no UI), so "VersionNT OR Version9X" packages stay with msiexec.
Measured (j98 VM): VC++ 2010 vc_red.msi (version 3) -> "msiexec for" -> Windows 98's MSIEXEC wizard; Temurin JDK 17 and
Liberica JRE 21 MSIs -> "modern install" (reason 1) -> full wizard (license, scope, feature tree, progress, finish),
installed, JTest 12/12 on both; cancel path ("interrupted", 1602) quiet; removal through the Uninstall entry (Windows 98's
msiexec with the converted cached package) "Removal completed successfully" for both; KEXSETUP /u restored the verb,
deleted KEXMSI.EXE and its value and rule. Temurin's wizard bitmaps stay blank (its images; Liberica's show).
Regression: kextest 849/0, JTest 12/12 on Java 8u513, 17, 21.
Found on the way (not changed here): KEXSETUP /u followed by a reinstall WITHOUT a restart loses KEXNT.DLL/KEXVER.DLL:
/u schedules the in-use files for deletion in WININIT.INI, the reinstall sees "same" files and skips them, the next
boot deletes them (every modern program then fails with CreateProcess error 31).

## Build 175 - Chromium's blank first tab fixed (stale section-access entries)

Symptom: on about 2 of 3 cold starts the first tab stayed white; its renderer ended itself with exit 0 about 9 s after
start (every Mojo endpoint closed in the same ms after an I/O completion), RenderViewTerminated status 0 gave no sad tab,
and the next key press hit a freed UI event handler in the browser (CHROME.DLL+c2c3064, EF poison). Measured: b169 8/10,
all builds before 171 64 %, build 171 67 % (rescored with the corrected harness detector agent98d/blank.py).
Chrome's NetLog (28 blank vs 14 drawn starts): blank starts fetch the page's HTML, styles, startup script and icons and
then nothing more.
Cause: shm_ext.c records the access of every section handle so DuplicateHandle can refuse a wider mask as NT does
(build of 2026-11-02; Chromium checks that a read-only region really is read-only by asking for FILE_MAP_WRITE). The
record is keyed by handle value and cleared by this process's own CloseHandle. Chromium's broker takes handles out of a
child with DuplicateHandle(child, h, ..., DUPLICATE_CLOSE_SOURCE), which closes h in the child without the child's kexnt
seeing it; Windows 98 reuses the value for the next handle, and the stale record (access 0x20007, map read+write) let a
later read-only region pass the write test. Chromium rejected that region, ipcz tore down the renderer's link to the
browser, and the renderer ended. New crash notes showed 24-53 stale entries per 8 starts.
Fix: each record keeps the Windows 98 kernel object of the handle (procspawn_ext.c kex_handle_obj, from the handle-table
entry) and is dropped when the handle now names another object. KexNG\SechObjCheck=0 = old behaviour.
A/B, Wikipedia cold starts: on 0/16 blank, off 7/8. 10-minute run with 12 tabs (Wikipedia, html5test, Hacker News,
Google, local pages; 384 MB of the shared arena taken; 14 tab switches by key): no blank tab, no browser crash, no
crash dump; Chrome ended background renderers itself when RAM and swap ran low.
Per process (W6, same run, 1 Hz samples): about 64 MB commit and 6.6 MB shared arena per Chrome process; at 27 processes
216 MB of the arena was still free, so on a 2 GB machine RAM and the 4 GB commit limit run out first.
kextest 849/0.

## Build 173 - FormatMessageW length (jusched.exe crash), doubled separators after a drive (hs_err path)

- jusched.exe (Java 8u513's update scheduler, NT 6.0 program) faulted ~5 min after every boot in an SSE2 wcslen
  (JUSCHED+45379 reading 004C9000, the end of the heap's committed memory) over "The system cannot find the file
  specified". Its WinErrorHandling.cpp calls FormatMessageW(1300h = ALLOCATE_BUFFER | FROM_SYSTEM | IGNORE_INSERTS)
  and turns every character below 20h among the RETURNED count into a space. kexnt sends IGNORE_INSERTS calls to the
  previous implementation, which counts the terminating NUL when it allocates (probe fmsgterm.c: 45 for 44 characters;
  44 with the caller's buffer) - the NUL became a space. fmtmsg_ext.c now returns NT's count. Verified: probe 44 in
  all four modes, jusched runs past the old crash time with no exception.
- HotSpot writes hs_err_pid*.log to <current folder> + "\\" + name: "C:\\hs_err..." in a root folder. NT collapses the
  doubled separator; Windows 98 fails with error 53. pipe_ext.c create_file_a_kex collapses repeated separators after a
  drive letter (UNC and \\?\ prefixes untouched). Probe dblsep.c: error 53 -> opened.
Regression: kextest 849/0, JTest 12/12 on Java 8u513 and 17.

## Build 172 - kexaudio: IAudioStreamVolume (sound in Basilisk and Mypal)

User report: Basilisk and Mypal play no sound. Their audio library is cubeb (gkmedias.dll), which takes WASAPI whenever a
default render endpoint exists (KEXAUDIO.DLL provides it on top of waveOut) and only otherwise falls back to winmm. While
setting up each output stream it asks IAudioClient::GetService for IAudioStreamVolume; kexaudio answered E_NOINTERFACE,
and cubeb abandons the stream ("Could not get the IAudioStreamVolume", string in both browsers' gkmedias.dll) - no
winmm fallback at that point, so silence without an error. The user's VMware VM had a working sound driver (SBPCI.SYS)
and both browsers had KEXAUDIO.DLL loaded. When the sound stopped was not bisected (on request); the cause above is
measured: with IAudioStreamVolume (per channel volume, applied with the stream and session volume when blocks go to
waveOut) Mypal starts its render stream (KEXAUDIO.LOG "Start (flow 0, 44100 Hz 2 ch, float) = 0") and a 20 s test tone
plays to the end. kexaudio now logs every Start and every GetService for an interface it lacks.

## Build 171 - shared arena: chrome.dll's pre-read no longer costs 235 MB; memory figures like NT

1. Shared-arena leak (W5). Chromium's browser pre-reads chrome.dll at every start (CreateFileMapping with SEC_IMAGE,
   MapViewOfFile, touch, unmap, close). kexnt builds image views itself (imgsec_ext.c: private memory + ReadFile of each
   section). One ReadFile of chrome.dll's 235 MB .text left a 235 MB reservation in Windows 98's shared arena
   (0x80000000-0xBFFFFFFF) that stayed after the read, the unmap and the close, until Windows restarted.
   probes/preread.c: arena free 940 MB -> 704 MB, largest allocation 240832 KB with 0 committed. probes/arenacen.c
   (census of every arena allocation, by kind) found it at Chrome's peak, and it stays after Chrome exits.
   imgsec_ext.c now reads in pieces of at most 1 MB: arena free stays 940 MB. KexNG\ImgSecChunk=0 = one read (A/B:
   704 MB again). In a Chromium run with the 384 MB display-block imitation (arenatake), the arena's low point went from
   195-213 MB free (largest hole 111-129 MB) to 438 MB (largest 181 MB).
2. Memory figures (W4). GlobalMemoryStatusEx / GetPerformanceInfo / QueryMemoryResourceNotification for modern programs:
   page file = commit limit (RAM + swap file maximum: MaxPagingFileSize, else swap + free disk, below 2 GB), available
   = limit - VMM commit (HKEY_DYN_DATA\PerfStats, in bytes on 98 SE), commit peak tracked (memstat_ext.c
   kex_commit_figures). Was 0/0 (Windows 98 has no page-file figures). probes/memnt.c: equal to the VMM counters
   (limit 4094 MB on 2 GB RAM; 4094 vs real 4090 on 4 GB RAM). KexNG\NtMemFigures=0 = old figures.
3. Commit limit measured (W8, docs only): Windows 98 commits about 4 GB in total whatever the RAM size (probes/commitx.c,
   several processes): 2 GB RAM -> 4094 MB with a 2047 MB swap file; 4 GB RAM (about 3 GB seen) -> 4090 MB and the swap
   file never grows past about 1.1 GB. MinPagingFileSize above 2 GB is ignored. Wiki: Status and Limitations.
4. Diagnostics for Chromium's blank first tab (all off by default): hwbp_ext.c (KexNG\HwBreak "<cmdline part>|MOD+off"
   hardware breakpoints logged by kexnt's exception handler), hang_ext.c (KexNG\HangDumpChildren=1: KEXDUMP also dumps
   child processes), pipe_ext.c result ring (KexNG\PipeRing bit mask) dumped at exit.
W2 status: the blank tab (its renderer ends itself with exit 0 after an I/O completion; every Mojo endpoint closes in the
same ms) shows on about 2 of 3 cold starts of the 2 GB test VM (129 of 188, steady in every condition: with or without
the 384 MB arena take, ImgSecChunk on or off, fresh boots, all day). CORRECTED after the release: the release notes said
"comes and goes over hours" - that came from the harness's blank detector, which called a white page "drawn" when the
desktop showed beside a smaller Chrome window. Chrome's NetLog of 28 blank vs 14 drawn starts: blank starts fetch the
page's styles, startup script and icons and then nothing; the page's second script batch and Chrome's own preloaded
New Tab page (Google fonts, doodle, search warmup) never load - the stall is on the renderer / IPC side, not the page.
kextest 849/0.

## Build 170 - Java 17 and Java 21 run (Eclipse Temurin JDK 17.0.17, BellSoft Liberica JRE 21.0.13, 32-bit)

Java 9 and later run only on NT. Each step below was measured on the j98 test VM (clean DMA base + Java 7/8 from
build 168); the JDK 17 / JRE 21 MSIs were installed with probes/msiinst.c (MsiInstallProductW from a modern process).
1. MSI launch conditions ("Windows 7 or later is required"): msicompat_ext.c now answers VersionNT / WindowsBuild /
   ServicePackLevel with the version the installing program is configured to see (capped at 6.3.9600), XP SP2 otherwise.
2. jvm.dll imports: VirtualAllocExNuma, GetNumaNodeProcessorMask, GetProcessGroupAffinity, RaiseFailFastException,
   FindFirstStreamW/FindNextStreamW (installer_ext.c; one NUMA node, one processor group, no alternate streams).
3. "fatal error: Unknown platform" (os_windows.cpp: HotSpot 9+ refuses the 9x platform). kexver.c java9_process: a
   program with jli.dll beside it and ..\lib\modules (the runtime image only Java 9+ has; Java 7/8 have lib\rt.jar) sees
   Windows 8.1 in profile WIN98VER, in every module of the process. Not Windows 10: ucrtbase 10.0.26100 then keeps
   per-thread data at TEB+0xFE8, past the end of Windows 98's thread block. KEXSETUP retargets KernelEx's stock
   *\JVM.DLL = DCFG1 to WIN98VER; Java 7/8 keep seeing Windows 98.
4. "Failed setting boot class path": os::stat checks "\\?\C:\...\lib\modules" with GetFileAttributesExW (proven with
   probes/dbg.c breakpoints: error 123). With any junction recorded (Java 8 creates Java\latest\jre-1.8) link_ext.c's
   ANSI path handed the prefixed name to Windows 98 unchanged. resolve() now always returns the name without "\\?\"
   ("\\?\UNC\srv\x" becomes "\\srv\x").
5. "memory to guard stack pages" (stackOverflow.cpp): HotSpot commits the lowest 16 KB of each thread stack, protects it
   PAGE_READWRITE|PAGE_GUARD and decommits it when the thread ends. Windows 98 owns its stack pages (kex_VirtualAlloc
   already reported the commit as done); kex_VirtualProtect and kex_VirtualFree(MEM_DECOMMIT) now acknowledge the
   calling thread's own stack pages too. Deep recursion still ends in StackOverflowError (JTest).
6. javac.exe (no rule = Default mode): the JDK's own api-ms-win-core-kernel32-legacy-l1-1-1.dll forwards to
   VerifyVersionInfoW, which Default mode hides; KernelEx resolves forwarders with the EXE's configuration and stopped
   with a system-modal "kernel32.dll!VerifyVersionInfoW is not available" (the VM hung in that box). KEXSETUP rules
   *\BIN\JAVAC.EXE, JAR, JSHELL, KEYTOOL ... = WIN98VER (Java's tool names; kinit/klist/ktab left out because MIT
   Kerberos uses them). Default mode itself stays unchanged (exposing VerifyVersionInfo there broke MSI 2.0, build 149).
7. Java 21 crashed intermittently in jvm.dll (compiler arena and AWT): kexnt's crash report (new: region, allocation
   layout, first bytes of the faulting address) showed a block handed out past the committed end of a Windows 98 heap
   segment. Windows 98's process heap aligns to 4 bytes (probes/heapalign.c: 194 of 256 blocks at 4 mod 8); NT
   guarantees 8, and the arena's objects sat at 4 mod 8. bigheap_ext.c: process-heap blocks of modern programs get 8
   extra bytes; the program sees the first 8-aligned address, and a tag below it (never a valid 98 block header: top bit
   clear) gives the distance to the real block for HeapFree / HeapSize / HeapReAlloc. probes/heapstr.c: 63 million
   threaded heap operations without a fault before and after. Java 21: 5 of 5 runs pass after, most runs crashed before.
Verified on the release ISO: JTest 12/12 (now with a deep-recursion test) on Java 7u80, 8u181 and 8u513 (Windows 98),
Temurin 17 and Liberica 21 (Windows 8.1, two runs each); javac 17 compiles; kextest 849/0; Mypal 29 and Firefox 52
load, scroll and benchmark as before (BENCH dom 74-84 / canvas 42-50 ms); Chromium starts (its known blank-tab /
key-press crash, CHROME.DLL+c2c3064, unchanged).
Open: jusched.exe (Java 8 Auto Updater) faults at start (JUSCHED+0x45379, an SSE2 pcmpeqw string scan reading past a
buffer into an unmapped page); HotSpot's error file path "C:\\hs_err_pid*.log" fails with error 53 on 98; double-clicking
a Java 17/21 MSI still runs Windows 98's msiexec (MSI 2.0, cannot open version-4 compound files) - a modern MSI
launcher is a user decision; programs that embed Java 9+ through their own EXE (no rule) are not covered; KernelEx's
jemalloc heaps (HeapCreate) can return tiny blocks at 4 mod 8; other programs that ship the app-local Universal CRT
forwarders and run in Default mode hit the same VerifyVersionInfoW stop as javac did.

## Build 169 - Chromium's crash handler writes crash dumps; commit limit answered like NT

Chromium's browser pings its Crashpad handler with TransactNamedPipe; the handler writes the reply and calls
DisconnectNamedPipe at once (crashpad exception_handler_server.cc). kexnt's TransactNamedPipe was a write plus a separately
polled read, and DisconnectNamedPipe wiped both rings, so the reply was gone before the client looked: ERROR_PIPE_LISTENING
(0x218), "crash server failed to launch", and every later fatal event ended without a dump. probes/npxact.c (Crashpad's
pattern, 1000 rounds, two processes): build 167 1000/1000 failed with 0x218; now 1000/1000 ok.
1. pipe_ext.c: a client read that is pending (synchronous ReadFile, or TransactNamedPipe counted from before its write, as
   NT's transceive) is counted on the instance (cli_rd_pend). DisconnectNamedPipe keeps the first reply message for that
   client connection (late reply, NP_LATE 2 KB per instance, arena layout version 5); the pending read gets it. A
   disconnected client end gets ERROR_PIPE_NOT_CONNECTED (NT) instead of the server-side ERROR_PIPE_LISTENING.
   KexNG\PipeLateReply=0 restores the old behaviour (A/B: 1000/1000 fail again).
2. With the handler running, the first browser crash crashed the HANDLER: crashpad's nt_internals.cc resolves
   NtSuspendProcess with GET_FUNCTION_REQUIRED and called NULL (on 98 address 0 is DOS memory, EIP 7). ntproc_ext.c adds
   NtSuspendProcess / NtResumeProcess (every thread of the process via Toolhelp + OpenThread, never the caller) and
   RtlGetUnloadEventTraceEx / RtlGetUnloadEventTrace (an empty trace at kexnt addresses, same in every process).
3. The snapshot then failed (browser ended with 0xFFFF7002 "snapshot failed"). probes/cpsnap.c walks the handler's steps:
   - NtQueryInformationProcess(ProcessBasicInformation) of another kexnt process now returns that process's real
     emulated PEB (kexnt.dll has the same address everywhere; used only when ReadProcessMemory confirms its Ldr and
     ProcessParameters point at kexnt's blocks and ImageBase matches), so ProcessParameters/CommandLine/Ldr (95 modules)
     read correctly; the build-131 ImageBase-only record stays for children kexnt has not started in yet.
   - NtQueryInformationThread(ThreadBasicInformation) of another thread: TebBaseAddress = base of its FS selector (98
     TIB, stack range read correctly), UniqueProcessId = the thread's own process (was the caller's).
   - ReadProcessMemory by NT programs fails for NT's never-mapped first 64 KB (98 DOS memory read as "valid" garbage).
Result: a browser crash now gives a valid minidump (exception record, 47 threads with stacks, 89 modules) and the browser
ends with the exception code, as on NT. kextest 849/0.
Also new probes: memfig.c (1 Hz memory timeline: RAM, page file, VMM commit/swap/locked/free, shared arena), arenatake.c
(reserve N MB of the shared arena like SoftGPU/VMware display blocks).
4. Commit limit (W3): Windows 98 answers a commit beyond RAM + swap file with ERROR_NOT_ENOUGH_MEMORY (8), the same code as
   a full address space (probes/commitx.c: second process failed at 4090 MB system commit with 8). NT says
   ERROR_COMMITMENT_LIMIT (1455), the only code 32-bit Chromium's PartitionAlloc recovers from (it ends a background
   renderer instead of crashing). mem_ext.c: a modern program's MEM_COMMIT that fails with 8 although the address space is
   there (inside its own reservation, or a same-size reservation succeeds now) returns 1455. KexNG\CommitLimitError=0 =
   old code. Measured: kexnt probe at the limit 1455 (off: 8); past the end of a reservation still 8. The swap file
   grew to Windows 98's 2047 MB maximum without stopping earlier (56 GB free disk).
Also included: the unreleased build-168 work from the main line (Java 8 installers on a stock Windows 98 SE).
Diagnostics: pipe_ext.c notes queued pipe requests that end with an error or 0 bytes and ReadFile/WriteFile on event
handles that are no pipe end.
Findings for W2 (not fixed yet): the "blank first tab" = the tab's renderer ends itself (exit 0, its own main loop
returns) ~5 s after start while its page loads; no pipe error from kexnt precedes it; the page's subresource requests stop
then; reload does not recover the tab; the next keypress is dispatched to a freed UI event handler in the browser
(CHROME.DLL+c2c3064, EF poison) - now captured by Crashpad dumps. About half of cold starts show it on the 2 GB test VM.
## Build 168 (released as part of build 169) - Java 8 installers on a stock Windows 98 SE (Internet Explorer 5)

Re-tested Java 7u80, JDK 8u181 and JRE 8u513 on the clean DMA base (98 SE with Internet Explorer 5, upgraded from
build ~123): JDK 7 and JDK 8 installed, JRE 8u513 and the JDK's public JRE 8u181 failed (MSI 1722 -> 1603). Build 149
had passed on a VM with Internet Explorer 6. Causes, each from the installers' own logs:
1. JRE 8u513: installer.exe loads bin\deploy.dll, "linked to missing export WININET.DLL:InternetSetCookieExW" -
   Internet Explorer 5's WININET has InternetGet/SetCookieA/W but not the Ex forms. inet_ext.c: InternetSet/
   GetCookieExA/W on top of the plain functions (flags and P3P header not applied; result 1 = stored); when WININET
   has the Ex form (Internet Explorer 6), that one is called.
2. Public JRE from JDK 8u181 (jre.exe LAUNCHEDFROMJDK): "CryptCreateHash(32780) failed ... 0x80090008" in
   DeleteFaultyBaseImage - Windows 98's providers have no SHA-256. kex_CryptCreateHash hands out a kexnt hash object
   (the SHA-256 of authsha2_ext.c) when the provider refuses CALG_SHA_256 for an unkeyed hash; CryptHashData,
   CryptGet/SetHashParam (HP_ALGID, HP_HASHVAL, HP_HASHSIZE), CryptDuplicateHash, CryptDestroyHash serve it, signing/
   verifying with it fails with NTE_BAD_ALGID; all other handles go to Windows. probes/sha256api.c: "abc" and a 1 MB
   buffer in pieces match FIPS 180-2 / Python, duplicates too, SHA-1 still from Windows.
3. Java Auto Updater (au.msi custom action): "Registry::setPermissions() ... error 120" = RegSetKeySecurity is a stub
   on 98. sec_ext.c: RegSetKeySecurity succeeds for an open key (nothing to apply - 98's registry has no security),
   RegGetKeySecurity returns a self-relative descriptor without a DACL (full access), like kex_SetNamedSecurityInfo.
4. After a failed install the MSI rollback removed the JRE's files, but kexnt's KEXCRASH/KEXTL/KEXPROF logs of
   installer.exe stayed in C:\Program Files\Java\jre1.8.0_513 and the next install refused: "INSTALLDIR ... is not
   empty" (610018). crashlog_ext.c kex_logdir_for: programs under Program Files (ProgramFilesDir, long or short form)
   now log to %WINDIR%\KEXLOGS\; all other programs keep their logs next to the program.
Verified: JRE 8u513 installs with the Java Auto Updater; JDK 8u181 installs its public JRE 8u181; JDK 8u181 removal +
reinstall; JTest 12/12 on 7u80, 8u181 (JDK's JRE) and 8u513; jusched.exe runs.

## Build 167 - rotated text drawn rotated (html5test's expander arrows)

After build 166 the page painted, but rotated glyphs were missing (html5test's ▸ expanders). Windows 98 GDI cannot rotate
through a world transform, but it rotates TrueType text drawn with lfEscapement (probes/escape.c: glyph-index text in all
four directions, lpDx advances along the rotated baseline). KexNG notes showed cairo drawing each arrow into a small
glyph mask (6x4 .. 10x6 px) with a 90-degree matrix. kexnt now remembers a rotated matrix per DC (SetWorldTransform),
draws ExtTextOutW on that DC at the matrix-mapped device position with an escapement copy of the selected font (size from
the matrix's scales, advances scaled), and answers GetGlyphOutline(GGO_METRICS) on that DC in rotated device space
(box, origin and advance rotated - cairo's 90-degree "swap axes" case builds its glyph mask from these). The record is
forgotten at RestoreDC, DeleteDC, ModifyWorldTransform and the next unrotated SetWorldTransform; KEXSETUP also routes the
NT profile's GDI32.ModifyWorldTransform to KEXNT.0 (kexnt calls KernelEx's version). Measured: html5test's arrows in
Basilisk and Mypal match the Wine reference; Page Down clean in both; window drags clean; kextest 849/0.
Limits: only TrueType text rotates on Windows 98; shear and mirroring are dropped.

## Build 166 - SetWorldTransform with a rotation (Basilisk / Mypal pages lose content while scrolling)

User: Basilisk shows missing and overlapping blocks after scrolling (html5test, other sites). Reproduced with Down-arrow
steps on html5test: newly scrolled-in rows got their "Yes" but no label, icon or check mark, section headings were
missing, and rows of earlier scroll positions stayed in the retained layer buffer (layers.dump: one page layer, valid ==
visible). The same build under Wine (NT GDI) paints every step correctly. GdiCallTrace: Gecko simply issued no drawing
calls for the missing items (e.g. no blue FillRect for a heading inside a repainted strip). Cause: cairo selects every font
with SetGraphicsMode(GM_ADVANCED) + SetWorldTransform(the font's device matrix) and turns a FALSE into an error that
sticks to the drawing context, so the rest of that paint is dropped. KernelEx's SetWorldTransform_NT (NT profiles,
core.ini [NT40.names] kexbases.1) emulates scale + offset with the mapping mode and refuses any rotation; html5test's
expander arrows are CSS-rotated glyphs. Measured with the new kexnt route: Basilisk and Mypal call SetWorldTransform with
m11=0, m12=-1, m21=1, m22=0 (90 degrees). kexnt now owns that route (KEXSETUP: GDI32.SetWorldTransform=KEXNT.0; uninstall
restores kexbases.1), keeps KernelEx's emulation (the second "SetWorldTransform" entry of kexbases' table) and accepts a
rotated or sheared matrix reduced to its axis scales, so the glyph is drawn without its rotation instead of the paint
being lost. KexNG\NoRotateXform=0 restores the refusal. A/B on html5test, 8 Down-step frames: with it every frame matches
Wine; without it the old glitch returns. Page Down in Basilisk and Mypal clean; window drags clean; kextest 849/0.
Rotated text: build 167.

## Build 165 - cache DCs changed after ReleaseDC (window smearing in Basilisk / Mypal)

User: Basilisk and Mypal leave stale copies of their window on the desktop and inside the window when it is dragged
(also on other sites and in the browser's own UI). Reproduced with fast drags through all screen corners: 3/3 smeared.
Not the display driver (std VGA too), not Explorer (Notepad drags clean). Off-main-thread compositing switched off
(layers.offmainthreadcomposition.force-disabled, test only) -> about 20 drags clean, so the compositor thread is the
trigger. KexNG\GdiCallTrace: its window-DC blits use the right origin and the right dirty strip (GetDCOrgEx =
ClientToScreen, clip box = newly exposed area), no move falls inside GetDC..ReleaseDC; probes/pollupd.c: the desktop's
update region is set and cleared within ~1 ms of each move, yet the pixels stay stale. The trace shows why: after
WinCompositorWidget::EndRemoteDrawing releases the window DC, cairo_surface_finish restores its "initial clip" on the
same handle (SelectClipRgn(NULL) + IntersectClipRect(saved clip box)). Windows 98 has a handful of cached window DCs
shared by all programs and does not reset a cached DC's clipping when it hands it out (NT does). The next owner -
Explorer's desktop BeginPaint, the browser's own BeginPaint - paints through that leftover clip; Windows counts the
whole update region as painted. gdiguard_ext.c now remembers cache DCs a thread released (not CS_OWNDC/CS_CLASSDC
windows) and ignores that thread's clip / origin / mode changes on them (SelectClipRgn, ExtSelectClipRgn,
IntersectClipRect, ExcludeClipRect, OffsetClipRgn, Set{Viewport,Window}OrgEx, SetGraphicsMode, SetMapMode, RestoreDC,
world transforms) until GetDC/GetDCEx/GetWindowDC/BeginPaint hands the handle out again. KexNG\CacheDcGuard=0 switches
it off for A/B tests. Measured: Basilisk 4/4 and Mypal 4/4 fast drags clean with it, Mypal 3/3 smeared without it.
Still open: html5test scrolling in Basilisk (blocks missing / overlapping after Page Down) - a separate content-painting
problem (cairo paints only 256-px bands per scroll frame on 98, Wine also fills the full-width strip).
Also in this round: region/clip coordinates clamped to +-32767 (98 keeps them 16-bit and wraps; probes/rgnbig.c), and
the opt-in diagnostics GdiFailTrace / GdiCallTrace (C:\GT.ON arms it; C:\GCT_<pid>.LOG, C:\GCTD\ bitmap dumps).

## Build 163 - web fonts Windows 98 registers but cannot find by name (garbled page text)

User's screenshots (Mypal, html5test.co): page text like "+70/ GHlQhV" for "HTML5 defines" - the web font's glyph
numbers drawn in another face. probes/webfonts.c (faces GDI enumerates vs. the faces kexnt recorded, each checked with
CreateFont + GetTextFace): of html5test's two web fonts one gave "GDI selects Tahoma - MISMATCH"; it was not enumerated
although AddFontResource had returned 1. Its OS/2 table declares no code pages (ulCodePageRange1/2 = 0, typical for icon
and subset fonts); Windows 98 takes a font's character sets from those bits. probes/addfont.c with the same file: as
served -> Tahoma, with only the Latin-1 bit set -> its own name. font_ext.c now writes such a font with the Latin-1 bit
(OS/2 checksum recomputed; only kexnt's temp copy) and, after AddFontResource, checks that CreateFont really selects
the face; if not, the font is removed and AddFontMemResourceEx fails, so the browser falls back to a normal font
instead of drawing garbage. Measured: both html5test fonts selectable, the page shows "YOUR BROWSER SCORES 447 OUT OF
588 POINTS", its sections and readable text, scrolling clean. kextest 849/0.
Not yet investigated: Basilisk repaint problems (overlapping stale content, black drop-down list) from the user.

## Build 162 - web fonts no longer leak into other programs' font lists (Mypal/Basilisk glitches)

Windows 98 has no private fonts: kexnt's AddFontMemResourceEx registers a web font with AddFontResourceA (font_ext.c,
build 41), visible to every program, and it stayed registered when the browser crashed or was killed (only a clean
exit removed it). Measured (probes/gdires.c counts "uf..." faces - Gecko's unique web-font names): fresh boot 0, Mypal
on html5test.co 4, after killing Mypal still 4; the next Mypal session took them for system fonts: every "5" of its tab
title was drawn with html5test's icon font (an HTML5 shield), toolbar buttons were blank, and html5test's own tests
stalled (score never shown). Now kexnt records each web font it registers (HKLM\Software\KernelEx\KexNG\WebFonts:
file -> "owner pid|face", face read from the font's name table) and forgets it on removal; a modern program's font
enumeration (EnumFontFamilies[Ex]A/W, EnumFontsA/W via gdiguard_ext.c) skips those faces, and its first enumeration
removes the fonts of processes that no longer exist (RemoveFontResource, delete the file). Measured with build 162: after
the kill the restarted Mypal removed the 4 leftover fonts (count 0), its UI is correct, and html5test runs to its
results. Open: html5test's score heading is drawn with the icon font (two web fonts confused) - next.

## Build 161 - signatures of big files when the shared arena is fragmented (.NET 4.0 "Download failed")

User (after a long session): the .NET 4.0 setup ended with "Download failed with error code 0x800B010B"; its log:
"netfx_Core.mzz: failed to get certificate. Error: HRESULT 0x80092009" within one second (hashing that 181 MB signed
cabinet takes 30 s). Windows 98's CryptoAPI (CryptQueryObject, and WinVerifyTrust through MSSIP32) maps the WHOLE file
into the shared arena (0x80000000-0xBFFFFFFF, one address range for every process's mappings). Measured with
probes/arenafill.c (page-file mappings until the largest free arena block is below 150 MB) and probes/cqo.c: largest
free block 142 MB -> CryptQueryObject fails on the 181 MB cabinet, succeeds on SetupUtility.exe; unfragmented both
succeed, with Windows 98's CRYPT32 and with the user's IE6 SP1 CRYPT32 alike (their 4.0 setup also installed in the VM
without fragmentation). Fixes, all reading with plain ReadFile:
1. authsha2_ext.c kex_CryptQueryObject: when Windows' call fails for a file and an embedded signature was asked for,
   the PKCS #7 is read from the PE certificate table / cabinet reserve / MSI DigitalSignature stream and given to
   Windows' CryptQueryObject as a blob; the result is reported as embedded (content type 10).
2. kexnt's own Authenticode check (used when WinVerifyTrust fails) read only RFC 3161 timestamps: legacy_timestamp
   now verifies the classic PKCS #9 counterSignature (signingTime, signer among the outer certificates) - the 2010
   package's certificate is otherwise "not valid at the signing time".
3. sig_alg accepts OIW sha1WithRSASignature (1.3.14.3.2.29), used by "Microsoft Code Signing PCA" and "Microsoft
   Timestamping PCA" (issued by Microsoft Root Authority) - otherwise "no trusted root certificate".
4. From an independent review of the new path: the MSI (compound file) parser bounds the FAT, DIF and chain sizes
   (a crafted file could make nfat*ss or n*ss wrap to a 0-byte heap block) and accepts only the standard sector sizes.
Measured end to end (VM, arena filled to < 150 MB free): build 160 exit 0x800B010B as the user's; build 161 exit 0,
.NET 4.0 installed ("Authenticode verified by kexnt, Windows said 800b0003", "CryptQueryObject ... kexnt read it from
the file"). Suites CORE20 24/1 (RSA), NET40 13, WPF 5, WINFORMS 2; kextest 849/0.
Also seen once in that VM during the .NET 3.5 install: Explorer "fatal exception 0E at 0167:BFF92B9E" and a hung DOS
box (Winoldap) - not reproduced, cause unknown.

## Build 160 - stale *\SETUPENGINE.DLL = WINXP rule removed (.NET 4.0 "WIC missing")

Read from the user's own disk image (read-only: qemu-img dd -U, FAT32 reader; nothing booted): every .NET 4.0 setup log
("Microsoft .NET Framework 4 Setup_*.html" in WINDOWS\TEMP) says "OS Version = 5.1.2600 ... Service Pack 2" and the
WICNotFound_x86 blocker evaluated true, although the package and C:\NET40X\SETUP.EXE have XP SP3 rules and the real WIC
(WindowsCodecs.dll 716288 bytes) is in SYSTEM. The registry had the module rule *\SETUPENGINE.DLL = WINXP, listed in
KexNG\ExeRules (written by KEXSETUP), and kexsetup.log said "rule *\SETUPENGINE.DLL = WINXP (kept)": the first build-124
version wrote WINXP, build 144 retired only the later WINXPSP3 value. A module rule beats the program's profile, so
SetupEngine.dll (which reads the version and evaluates the blockers) saw XP SP2; under SP0-SP2 the WIC blocker reads
%windir%\system32\windowscodecs.dll, a folder Windows 98 does not use. KEXSETUP now retires that value too (only when the
name is in ExeRules). Measured in the VM with the user's two registry values: build 159 "You must install the 32-bit
Windows Imaging Component"; after installing build 160 ("default rule *\SETUPENGINE.DLL (WINXP) removed") the licence page.
kextest 849/0.

## Build 159 - volume changes take effect at once

User: VLC's volume slider (working since build 157) changed the sound only after a long delay. kexaudio applied stream x
session volume in IAudioRenderClient::ReleaseBuffer, i.e. before the samples entered the stream's ring, which holds
everything the program buffered ahead (VLC keeps it full). The gain is now applied in feed(), when a block goes to
waveOut (at most NQ = 4 blocks of 20 ms ahead). Measured (QEMU wavcapture, 440 Hz tone, one Ctrl+Down): the level
changes 0.20 s after the key press, VLC's own handling included. 7-minute WMA in VLC with 26 volume changes: no crash
(the user's crash "invalid page fault in KERNEL32.DLL at bff7b9a6" after ~5 min of a WMA, return address in kexnt's
guard_call, WINMM on the stack, is not reproduced; their KEXCRASH_vlc.LOG is needed). kextest 849/0.
.NET 4.0 "WIC missing" although WIC is installed: the WICNotFound_x86 blocker applies only when the setup believes it runs
on XP SP0-SP2 (TargetOS 5.1.0-5.1.2) and then reads %windir%\system32\windowscodecs.dll, a folder Windows 98 does not
use. Measured: with KernelEx-NG's automatic XP SP3 profile the blocker does not apply even with WindowsCodecs.dll removed.
The user's Setup.exe ran with "Windows XP SP2" (KernelEx tab) - use XP SP3 or no manual setting.

## Build 158 - window classes with CS_DROPSHADOW (VLC's menus)

VLC 3.0.24 crashed as soon as a menu opened (user: "VLC caused an invalid page fault in module LIBQT_PLUGIN.DLL"; VLC's
own crash log empty). Under KEXDBG, Qt's debug output: "QApplication::regClass: Registering window class
'Qt5QWindowPopupDropShadowSaveBits' failed", "create: CreateWindowEx failed", "Failed to create platform window for
QWidgetWindow(... "QMenuClassWindow") with flags Popup|...", then the access violation at LIBQT_PLUGIN.DLL+1fca5a
(QWindow::handle() returned NULL, +1fca55). Qt 5 registers popup classes with CS_DROPSHADOW (0x00020000, Windows XP);
Windows 98 refuses the whole registration. gdiguard_ext.c kexg_dispatch: RegisterClass(Ex)A/W of a modern program get a
copy of the WNDCLASS(EX) without that bit (on XP it only adds a shadow). Measured: every VLC menu and submenu, the
Preferences dialog and its drop-down lists open; no crash. kextest 849/0.

## Build 157 - audio session volume (VLC's volume slider)

VLC 3.0.24 (default output "mmdevice" = WASAPI): the volume slider did nothing from 0 to 100 %, only above 100 % it got
louder. VLC's log (--verbose=2): "mmdevice error: cannot activate session manager (error 0x80004002)". VLC sets 0-100 %
only through the audio session's ISimpleAudioVolume (IAudioSessionManager::GetSimpleAudioVolume); above 100 % it adds
its own software gain. audio/kexaudio.c had no session manager. Now IMMDevice::Activate answers IAudioSessionManager and
IAudioSessionManager2 with the process's default session: IAudioSessionControl(2) (state active, empty names, no events
sent) and the session's ISimpleAudioVolume; every render stream multiplies its samples by stream volume x session
volume (mute from either). Measured with QEMU's wavcapture on a 440 Hz tone: 100 % RMS 8485, ten steps down RMS 1411
(VLC's cubic taper), 0 % RMS 0. kextest 849/0.
VLC's menu crash: fixed in build 158.

## Build 156 - SysLink for modern programs (.NET 4.0 setup's requirement dialog)

The user's .NET 4.0 setup (MSXML 3 present) still ended after its splash screen. Their KEXCRASH_setup.LOG: the setup
reads its XML, loads SetupUi.dll, then ExitProcess 5100 ("requirements not met") within the same second, no window.
SetupUi.dll shows unmet requirements in dialog 111 of 1033\SetupResources.dll (RichEdit20W + SysLink, Print/Save/
Continue/Close). SysLink comes with COMCTL32 6 on XP and later; Windows 98 has none, and KernelEx's own SysLink
(kexbases comctl32/syslink.c) is registered only when a program asks InitCommonControlsEx for ICC_LINK_CLASS - SetupUi
asks for 0xFF. The dialog could not be created and the setup ended silently. taskdlg_ext.c kex_InitCommonControlsEx:
in a modern program the call also asks KernelEx's implementation for ICC_LINK_CLASS (only when the previous
implementation is not COMCTL32's own, which fails on unknown flags). Measured on a clean 98 SE (.NET 3.5 + MSXML 3,
setup copy started without /x86 - the ArchitectureSwitchMissing blocker): build 155 exit 5100 and no window; build 156
"Blocking Issues" dialog with its links. The windowed setup with all prerequisites shows its licence page (the
RebootPending blocker applies only without /q; Windows Update's SystemInformation object is missing on 98 and the setup
then assumes no reboot is pending). kextest 849/0.

## Build 155 - KernelEx tab list order, review fixes, .NET 4.0 MSXML 3 finding

1. .NET 4.0 needs MSXML 3 - measured why it cannot be MSXML 6. The .NET 4.0 setup creates DOMDocument30 first; Windows 98
   SE has no MSXML 3 (Internet Explorer 6 SP1 or Microsoft's MSXML 3 package bring it), and on REGDB_E_CLASSNOTREG the
   setup quits without a message (Setup_*.html: "CoCreateInstance(__uuidof(DOMDocument30)) failed with
   hr=-2147221164 / Class not registered"; the user saw the splash screen and then nothing). Tried: kexnt creating
   MSXML 6's DOMDocument60 instead (the .NET 3.5 SP1 setup installs MSXML 6). The setup then stopped at "Unable to find
   Language element for LangID=1033": SetupEngine.dll queries "//Setup/LocalizedData/Language" without a namespace
   prefix in documents with a default namespace - MSXML 3's default query language (XSLPattern) matches that, MSXML 6
   has only XPath, which does not. Bridging it would mean wrapping every DOM node object; not done. MSXML 3 stays a
   prerequisite (documented; KEXSETUP's log says when it is missing).
2. KernelEx tab: "Windows XP SP3" now follows "Windows XP SP2" (builds 149-153 listed it before SP2). The profile
   "Windows 98 SE + version API" is now "Default mode + version API": it always reported the real system (95, 98, 98 SE
   or ME); only the name said 98 SE. Its key stays WIN98VER, so program rules keep working.
3. Review fixes (independent review of builds 154/155): KEXSETUP keeps "default=" naming the same configuration (found
   again by name; the old index shift counted WINXPSP3 twice on a reinstall); ntfacade_ext.c caller_9x keeps its
   one-entry cache in one word (base | result), since build 154 every thread of a Windows 9x program can reach it.
Results on a clean Windows 98 SE with build 155: .NET 3.5 SP1 suites as build 154; without MSXML 3 the .NET 4.0 setup
fails as described (KEXSETUP log note shown); with MSXML 3 it installs, 4.0 suites CORE20 24/1 (RSA), NET35 10, NET40 13,
WF 3, WCF 6, WPF 5, XPS 4, WINFORMS 2; KernelEx tab list NT2K, WINXP, WINXPSP3, WIN2K3; kextest 849/0.
Open: Mypal on html5test.co - after scrolling, the sticky header is drawn mid-page with empty blocks around it (stale
repaint), and the test's score never appears (still "Transferring data" after 13 min).

## Build 154 - regressions of builds 150-153 fixed (Mypal start, MSLU in Windows 9x programs)

1. Thread stacks (mem_ext.c kex_stack_usable_base). Build 150 reports a thread's own stack from its usable start
   (Windows 98 ends a stack 0x12000 above its AllocationBase). Mypal 29 reserves exactly 1 MB; Windows 98 makes that
   region 0x110000, the usable part was 0xFE000, and Mozilla's GetWindowsStackSize
   (MOZ_RELEASE_ASSERT(stackSize >= 1 MB)) stopped Mypal at start: "Couldn't load XPCOM", then "exception 03H in module
   XUL.DLL" (int3 at XUL+4bdff3, ECX -> the assert text; VirtualQuery's MEMORY_BASIC_INFORMATION on the stack showed
   AllocationBase 006c2000 = 006b0000 + 0x12000, StackBase 007c0000). The reported base is now at most StackBase - 1 MB
   when the region holds 1 MB: Mozilla's JS limit (base + 40 KB) still ends 0x8000 above the last usable byte. Measured:
   Mypal starts, BENCH.HTM runs, a deep-recursion page ends in InternalError (depth 53627) and Mypal stays up. Stacks
   with more room (Pale Moon 35) keep the full correction.
2. MSLU in Windows 9x programs (gate_ext.c g9_GetProcAddress). Build 152 published LdrUnloadDll under NTDLL. In a
   Windows 9x program the gate hands GetProcAddress to KernelEx's resolver, whose configurations contain kexnt's NTDLL
   functions; MSLU takes a found LdrUnloadDll as "running on NT" and forwarded its W calls (unicows!wsprintfW ->
   USER32!wsprintfW) back into itself: Mypal's setup "caused a stack fault in module UNICOWS.DLL". Build 152's MSLU rule
   (ntfacade_ext.c kex_ntdll9x_gpa) covered modern programs only; the 9x gate now runs GetProcAddress through it too. The
   gate enters KernelEx's GetProcAddress by a jump with the caller's frame unchanged - KernelEx picks the API
   configuration from the caller's return address (a C wrapper made kexnt the caller). Measured: Mypal's setup shows
   its own "requires Windows XP" message, as with build 151.
Results on a clean Windows 98 SE with build 154: .NET 3.5 SP1 setup exit 0 (no error windows in per-minute screenshots),
suite CORE20 24/1 (RSA), NET35 10, WF 3, WCF 6, WPF 5, XPS 4, WINFORMS 2; kextest 849/0. The WINOLDAP general
protection fault a user saw in the interactive .NET 3.5 setup with build 153 did not occur in the quiet setup; its cause
is not proven.

## Build 153 - .NET 4.8 keeps its mscoree.dll

On Windows 7+ the .NET 4 shim SYSTEM32\mscoree.dll is part of Windows; the 4.8 setup (run with the Windows 7 profile)
therefore never installs it. Measured on clean Windows 98 machines: 4.8 installed directly -> no mscoree.dll at all (csc
and every .NET program: error 1157); 4.0 then 4.8 -> the 4.8 setup removes the 4.0 packages and with them mscoree.dll
("Info 1603 ... mscoree.dll is being held in use"), nothing replaces it. KEXSETUP now gives SYSTEM\MSCOREE.DLL a
SharedDLLs count of 1 (a system file, as on NT) when it has none; Windows Installer counts files that already have an
entry, so 4.0's install raised it to 2 and the 4.0 removal lowered it back to 1 and kept the file. Result: 4.0 -> 4.8
upgrade keeps mscoree.dll; 4.8 suite CORE20 24/1 (RSA), NET35 10, NET40 13, WF 3, WCF 6, WPF 5, XPS 4 (WinForms needs
Microsoft's gdiplus.dll). .NET 4.8 needs .NET 4.0 installed first (it brings the shim Windows 7 has built in).
RSA 1024: Windows 98 SE's export-restricted Base provider refuses exchange keys above 512 bits (NTE_BAD_FLAGS); the
128-bit providers come with Internet Explorer 6 - a Microsoft prerequisite, not emulated.
(Build 217, measured again: CORE20 "crypto" 80090009 is this CryptGenKey(AT_KEYEXCHANGE, 04000001) from mscorwks. RSABASE.DLL 5.0.1877.3 of
Windows 98 SE refuses it, 5.0.1877.7 of Internet Explorer 6 makes it, in a plain Windows 98 program too: probes/rsaprov.c. Not a
regression - build 191 fails the same way. Run CORE20 on a disk with Internet Explorer 6.)
GDI+ for .NET 4.x WinForms (loader_ext.c gdiplus_pick): .NET 2.0 (part of the 3.5 SP1 setup) installs Microsoft's GDI+
only into Framework\v2.0.50727 and loads it from there; .NET 4.x's System.Drawing loads "gdiplus.dll" from the system
path, where KEXSETUP put our small GDI+ (stubs/gdiplus.c, for WiX Burn). A modern program's LoadLibrary(Ex) of
gdiplus.dll by name or from SYSTEM now gets that Microsoft GDI+ when SYSTEM\gdiplus.dll is our stub (".buildid"); static
imports keep the stub. WINFORMS on 4.8: 0/2 -> 2/2; on 3.5 unchanged 2/2.
Clean-machine order 3.5 SP1 -> MSXML 3 -> 4.0 -> 4.8 (+WIC by the 3.5 setup): every suite passes on 4.0 and 4.8 except
CORE20's RSA case; mscoree.dll count 2 after the upgrade (.NET 2.0 holds one). kextest 849/0.

## Build 152 - .NET Framework 3.5 SP1 complete on a clean Windows 98 SE (WIC, XPS, the XP hotfix engine)

The .NET 3.5 SP1 offline setup now runs to the end on a machine with nothing but Windows 98 SE + KernelEx-NG, and its
Windows XP hotfix packages (Windows Imaging Component, XPS Essentials Pack: update.exe 6.3) install. Each cause below was
found with update.exe /log, KEXDBG and probes, in the order the setup hit them.

- **Setup start / 3.0 SP2 / ServiceModelReg.** `*\DOTNETFX35*.EXE` = WINXPSP3 (extraction "Unable to find a volume");
  merged MSI3 patch packages (`_kx98p.msi`) get the same XP launch/component/service-config fixes as the base package
  (msicompat_ext.c); psapi pid_of uses kex_process_id (Windows 98 has no GetProcessId: "the handle is invalid").
- **NTDLL for the hotfix engine (ntupd_ext.c).** RtlFreeAnsiString, RtlCharToInteger, RtlTimeToTimeFields,
  RtlDosPathNameToNtPathName_U, RtlRaiseStatus, LdrUnloadDll, LdrFindResource_U, LdrAccessResource, NtWriteVirtualMemory,
  NtYieldExecution, NtOpenSection, NtSetSystemInformation, the security-descriptor/ACL/ACE helpers, Zw* aliases,
  IMAGEHLP EnumerateLoadedModules64; RtlUnicodeStringToAnsiString with AllocateDestinationString (Windows 98's NTDLL
  executes an int 3 there); SystemTimeOfDayInformation accepts XP's 32-byte form (NT copies what the caller asks for).
  userenv: CreateLinkFileA / DeleteLinkFileA / CreateLinkFileExA (ordinals 119/121/138).
- **NTDLL facade vs. MSLU.** With LdrUnloadDll exported, unicows.dll (used by KernelEx's kexbasen) took Windows 98 for NT
  and recursed through kexnt's CreateProcessW (stack overflow on every CreateProcess from an NT program). Windows 98's
  and KernelEx's own components (subsystem < 5, loaded from SYSTEM or the KernelEx folder) now get Windows 98's NTDLL
  from GetModuleHandle/GetProcAddress, exactly as before the facade; program modules - also 9x-built ones such as the
  .NET 2.0 runtime, which resolves WPF's NTDLL P/Invokes - get the facade (ntfacade_ext.c caller_9x, knowndll_ext.c).
- **SETUPAPI private functions of XP (setupapi_ext.c).** update.exe takes pSetupStringTable* (Unicode string table with
  extra data), pSetupGet/SetGlobalFlags, pSetupGetRealSystemTime, pSetupGetFileTitle, pSetupVerifyCatalogFile,
  pSetupInstallCatalog and SetupVerifyInfFileW by GetProcAddress; without the string table: "InitializeCustomStringTable:
  Failed" (error 8). pSetupInstallCatalog adds the catalog to Windows 98's own catalog database through
  CryptCATAdminAddCatalog (driver subsystem), as NT does.
- **WINTRUST catalog API (wintrust_ext.c).** NT exports CryptCAT* from wintrust.dll; Windows 98 has them in MSCAT32.DLL.
  The WINTRUST names call 98's MSCAT32 (replacing the earlier always-failing stubs); CryptCATAdminRemoveCatalog (absent
  on 98) deletes the catalog file. update.exe then verifies update.inf against the package catalog with 98's
  WinVerifyTrust ("ValidateSingleFileSignature Failed" before).
- **What update.exe reads about the system.** HKLM\...\Windows NT\CurrentVersion "CurrentType" = "Uniprocessor Free"
  (checked/free check), and two data-only DLLs of ours in SYSTEM (ntdata/): PIDGEN.DLL with a "BINK" resource (edition:
  standard), HAL.DLL with only a version resource (InternalName hal.dll). KEXSETUP adds each only where missing and
  removes it with /u only if unchanged. No code, no Microsoft data; Windows 98 references neither file.
- **VerQueryValueA on a raw UTF-16 version resource (filever_ext.c).** update.exe maps hal.dll, FindResourceA(view|1),
  copies the block to 1.5x its size and calls VerQueryValueA; NT reads such blocks and puts ANSI strings in the upper
  part, Windows 98 does not. Windows 98's function runs first; only if it fails on a UTF-16 block is the value read
  here (probes/halver.c).
- **Which packages the .NET 3.5 setup runs.** It skips WIC when [winsys]windowscodecs.dll is at least 6.0.5840.16388
  and the XPS Essentials Pack when prntvpt.dll is at least 6.1.2600.5635 (baseline.dat DetectFile). Our WIC stub (for
  Firefox's import and the .NET 4.0 check, which wants 16387) said 16388, so the real WIC was never installed; it now
  says 16387 and the WIC package replaces it. The prntvpt stub keeps its version on purpose: the XPS Essentials Pack
  updates Windows XP's print spooler and installs a print driver, which must not touch Windows 98's printing.
- **The kexnt gate follows inherited profiles (gate_ext.c).** KernelEx gives a program without a rule its parent's
  configuration (core/resolver.cpp); the gate looked only at the program's own rule, so the WIC package started by the
  .NET setup ran update.exe with XP version answers but without kexnt ("InitializeCustomStringTable: Failed", and once a
  stack overflow through MSLU). The gate now walks the ancestors to the first one with a rule (LDR_NO_INHERIT respected).
  Windows 98's own programs (Windows and SYSTEM folders: regsvr32, rundll32, msiexec ...) stay 9x programs.
- **NTDLL view for MSLU only; NtSetSystemInformation hidden from GetProcAddress (ntfacade_ext.c).** Windows 98's NTDLL
  is given only to unicows.dll (a wider first rule also caught KernelEx-NG's own subsystem-4 api-ms/stub DLLs in SYSTEM).
  NtSetSystemInformation stays importable (update.exe) but GetProcAddress answers "not found" as on Windows 98:
  clr.dll 4.0 takes the lookup as its sign of an XP-class NTDLL and then tests the loader lock through [TEB+30h] as plain
  memory - on Windows 98 the process database - and stopped with fatal error 80131506 (WPF on .NET 4.0, every ngen
  worker). Found by bisecting the new exports (WPF 4.0 suite 5/5 with build 151, crash after, 5/5 with the fix).
- **Renaming a loaded DLL's file (sharedel_ext.c).** NT allows renaming a mapped image (not deleting it); Windows 98
  locks the file. .NET 4.0's ngen worker loads the native image it wrote and then moves it into the cache (error 5 ->
  the image was never stored). MoveFile of such a file copies it and deletes the old name once the module is freed -
  ONLY for files the process itself created for writing: a first version also took the in-use SYSTEM\mscoree.dll that the
  .NET 4.8 setup "renames" to replace it, and its later delete removed the NEW mscoree.dll (no .NET program started,
  1157). Every other loaded file keeps Windows 98's error and installers use replace-at-restart as before.
  Open: the stored 4.0 mscorlib.ni.dll then fails to load (1157), the runtime falls back to IL code (speed only).
- **.NET 4.0 prerequisites, as on Windows XP:** MSXML 3 (the 4.0 Setup.exe creates DOMDocument30 and quits after its
  splash screen without it; IE 6 SP1 or MSXML 3.0 SP7) and a real WIC (the 4.0 MSI's AppSearch needs windowscodecs.dll
  above 6.0.5840.16387, exclusive - our stub cannot satisfy both this and the 3.5 setup's 16388 test, see above).
- **Test harness note (not KernelEx):** the long "random" VM freezes were the guest turning the monitor off after 15
  idle minutes; QEMU's VGA BIOS faults on the VESA DPMS call (fatal exception 06 at C000:8008, blue screen invisible).
- **KEXSETUP:** `*\WIC_X86*.EXE` = WINXPSP3 (the standalone WIC package for .NET 4.x users); KEXDBG: KEXDBG_CHILD=1
  also debugs child processes (a wrapper that runs the real installer).
Results (clean Windows 98 SE + this CD, .NET 3.5 SP1 offline setup /q, no hand-made rules): setup exit 0 with WIC
installed by the setup itself; CORE20 24/1 (RSA needs the Enhanced CSP), NET35 10/0, WF 3/0, WCF 6/0, WPF 5/0 (with
RenderTargetBitmap -> PNG), XPS 4/0, WinForms 2/0.
.NET 4.0 on a clean machine (+ MSXML 3 + WIC): setup exit 0, no error dialogs; CORE20 24/1, NET35 10, NET40 13, WF 3,
WCF 6, WPF 5, XPS 4, WinForms 0/2 (needs Microsoft's gdiplus.dll). kextest 849/0.
OPEN: upgrading 4.0 -> 4.8 in place: the 4.8 setup exits 0 (Release 528049), but SYSTEM\mscoree.dll is in use during
the upgrade ("Info 1603 ... being held in use"), the replacement scheduled for the restart never happens and the old
file is gone - no .NET program starts (1157). Not yet known whether earlier builds behave the same (4.8 was only ever
tested as a direct install).

## Build 151 - XP SP3 profile independent of its list position

KernelEx builds configurations in [ApiConfigurations] order and an "inherit" must name one built earlier
(core/apiconfmgr.cpp: "Cannot inherit ... Configuration not found" -> __error). Build 150 listed WINXPSP3 (inherit=WINXP)
before WINXP, so XP SP3 was lost: the .NET 4.0 SFX could not start Setup.exe (0x80070667). KEXSETUP now writes WINXPSP3
with WINXP's own parent (inherit=NT2K), WINXP's contents and WINXP.names/.ordinals entries (minus the version functions it
replaces): the same configuration, valid in any position. Verified: core.ini, .NET 4.0 SFX starts Setup.exe again.

## Build 150 - usable stack size; CD folders; XP SP3 list position

- **Thread stacks (mem_ext.c).** probes/stackp.c: on Windows 98 the last usable ESP of every thread (main and
  CreateThread) is AllocationBase + 0x12000; NT can use nearly the whole region. Mozilla's GetWindowsStackSize
  (StackBase - VirtualQuery(stack).AllocationBase - 40 KB) put its JS limit 32 KB past the real end: Pale Moon 35
  "stack fault in module MOZJS.DLL" (user: EBP 006d2000 = 0x6C0000 + 0x12000). VirtualQuery of the calling thread's own
  stack region (same AllocationBase as the caller's ESP, checked with a second query - the EXE image below the stack
  must not shift) and GetCurrentThreadStackLimits report the region from the usable start.
- **CD layout.** SYSTEM, APISETS, STUBS, WIN10, TOOLS, TESTS; root = KEXSETUP.EXE + README.TXT. KEXSETUP srcfile()
  looks in the folders first, then next to itself (flat CDs still work; stale loose files lose). TESTS carries copies
  of kexnt.dll, kexver.dll, KEXALIAS.VXD (kexnt opens the VxD beside itself) for kextest. ISO writer: genisoimage when
  xorriso is missing (tools/mkiso.py is flat-only and now refuses folders).
- **KEXSETUP:** [ApiConfigurations] puts WINXPSP3 right before KernelEx's WINXP (XP SP2); "default=" follows its entry.
- Results: kextest 849/0 from TESTS; KEXSETUP from a folder holding only the new layout installs everything.

## Build 149 - Java 7 / 8 / latest 8; junctions and symbolic links; critical-section speed

Java (probes/java/JTest.java, 12 checks: files, NIO, threads, zip, time, charsets, sockets, HTTP, processes, memory,
AWT/Swing): Java 7u80, 8u181 and 8u513 install from their offline setups and pass 12/12 (8u513 also started through
the junction Java\latest\jre-1.8).

- **Speed (ntcs_ext.c).** Ordinary (Windows 98 layout) critical sections were passed on through kex_prev_impl, a
  by-name search of KernelEx's API tables, on every Enter/Leave since build 132. Looked up once now. Mypal (KEXPROF:
  KERNEL32 heap + lstrcmpA, KERNELEX.DLL, kex_prev_impl hot): DOM 3042 -> 78 ms, canvas 2270 -> 68 ms, load 9 -> 0.5 s.
- **Forwarder targets keep a reference (ntfacade_ext.c kex_FreeLibrary).** KernelEx resolves a forwarder to an
  already loaded target with GetModuleHandleA (no reference). The 8u513 installer loads ucrtbase.dll itself and frees
  it later: Windows 98 unloaded the CRT deploy.dll still used through its api-ms-win-crt forwarders (MSI 1722). Before
  a module is freed, if another loaded module forwards to it, it gets the one reference NT's loader gives (once).
- **Junctions / symbolic links (link_ext.c).** Empty folder/file + record (registry KexNG\Links + shared table
  "KexNG.Links.1"). kexnt's file functions translate paths through links (CreateFile, attributes, FindFirst/Next,
  Create/RemoveDirectory, Delete/Move/CopyFile, SetCurrentDirectory, change notifications, LoadLibrary, CreateProcess);
  the link answers as on NT (reparse attribute/tag, FSCTL_GET/SET/DELETE_REPARSE_POINT, CreateSymbolicLink, removing
  a link never touches its target). No link: one compare per call. probes/linktest.c: 42/42 (NT build), 9x build sees
  plain folders. Java's MSIMaintainJunction runs inside msiexec (a 9x program): profile WIN98VER for *\MSI*.TMP maps
  the link calls to kexver.dll jump thunks -> kexnt KexLink_*; a module built for 9x keeps its own functions
  (return-address check; the service forwarders got the same check).
- **Java rules (KEXSETUP).** KernelEx's stock *\JAVA.EXE / *\JAVAW.EXE = DCFG1 sort before more specific rules and
  KernelEx resolves forwarders with the EXE's configuration: 8u513's ucrtbase forwarder (VerifyVersionInfoW, hidden in
  Default mode) failed. Retargeted to WIN98VER (restored on uninstall); WIN98VER counts as a 9x profile in the gate.
- **Also:** records-only NT services (svc_ext.c), msiexec command lines for Windows Installer 2.0 (msicompat_ext.c),
  CryptBinaryToString/CryptStringToBinary (cryptstr_ext.c), SaferiIsExecutableFileType (8u513 awt.dll),
  GetFinalPathNameByHandleA, crash log: C++ throws no longer use up the 24 full exception reports.
- Known: Java Auto Updater MSI fails (not investigated); LoadLibraryEx(AS_DATAFILE) of an EXE returns error 11;
  after a failed JRE install the MSI rollback showed a fatal exception 0D in 16-bit code (not seen once the install
  succeeded).

## Build 148 - removing .NET 4.8 works (NT TEB->ReservedForOle)

Removing 4.8 rolled back: aspnet_regiis -u ended with "The process was terminated due to an internal error in the .NET
Runtime at IP CLR+3C1F3" (80131506) and waited on a hidden message box. Public clr.pdb (OMAP): CLR+3C1F3 =
StubHelpers::GetCOMIPFromRCW+0xEF, `mov edx, fs:[0F80h]` - NT's TEB->ReservedForOle (COM's per-thread SOleTlsData),
an inlined CoGetContextToken fast path that compares [edx+38h] (pCurrentCtx) with the RCW's context cookie; NULL means
"call SetupOleContext (-> CoGetContextToken) and read again". Probe tebole.c: reading fs:[0F80h] faults on Windows 98
(its fs segment is far shorter); inside that helper the fault is fatal. (The access violation itself was not in
KEXCRASH: thousands of first-chance C++ throws had used the 24-report budget first.)
veh_ext.c: the build 132 TEB TLS-slot rewrite now also takes `mov r32, fs:[0F80h]` and points it at a TLS slot of
kexnt's (kex_ole_tls); nt61_ext.c kex_CoGetContextToken / kex_CoGetObjectContext keep that slot's per-thread block
with +38h = the context token they return (the runtime's comparison then sees the context its RCWs recorded).
Result: aspnet_regiis -u finishes (16 s, exit 0); MSI removal of 4.8 and a fresh NDP48.EXE install succeed.
Known: the crash note for the rewrite reads "TEB TLS slot read ... index" (the index is kexnt's slot); the 256-byte
per-thread block is not freed at thread exit.

Reinstalling then froze the WHOLE VM 15-20 minutes into setup (ngen), also on build 146/147. Cause, proven step by
step: the VMM's memory-object table (pages at C0039728, free count at C0039B30) had a count larger than its zero
slots - a double free. The allocator (C0034B6F) only grows the table when the count is 0, so it then rescans a full
table forever (EIP around C0034B8E / C0003xxx). Caught at the free itself: a test-harness script patches the VMM free
routine (C0034C54) through QEMU's gdbstub to run a check routine that executes one marked byte only when the slot is
already zero, with a hardware breakpoint on that byte (a plain breakpoint on every free ran at 7 frees/s). The second
free comes from CloseHandle of a FILE MAPPING (K32 object type 0Dh, pager descriptor C0047BAE...) called by
kex_CloseHandle; the temporary trace named the file: System.EnterpriseServices.Wrapper.dll, mapped by mscorsvw TWICE
(CreateFileMapping SEC_IMAGE, then a plain read-only one with a view). probes/aliasloop.c mode 11 reproduces it in a
plain Windows 9x program: two unnamed read-only mappings of one file, a view of one, process exit -> a double free;
the same with ONE name for both -> none. (KEXALIAS.VXD was suspected and cleared: aliasloop modes 0-5 alias/unalias
thousands of times with no change; renaming it away only made ngen fail before compiling.)
shm_ext.c ro_share_name: every read-only mapping of a file opened read-only now gets a name (path hash, size,
last-write time, and - outside the build 85 rule for big program files - the process id), so a process has one
Windows 98 mapping object per unchanged file, as NT shares one section's pages. ngen install System.Design twice (37
assemblies each) under the catcher: no double free (before: 3 per install, then the freeze). Full cycle on build 148:
aspnet_regiis -iru, MSI removal of 4.8 (93 s, 0, NDP v4 key gone), NDP48.EXE /q fresh install (231 s, "Installation
completed successfully", Release 80EB1, 26 native image folders), no freeze; .NET 4.8 suite 88/88 and 3.5 suite 75/75 (CORE20 after the CryptCreateHash fix).
Known: ngen prints "Cannot delete file ...NativeImages_v4.0.30319_32\Temp\..." for each assembly (temporary copies it
still has open; the native images are installed) - those Temp folders stay on disk.
Also in this build: NT critical sections of CLR processes create their wait event only when first contended
(ntcs_ext.c); CryptGenKey/CryptImportKey with an ephemeral (CRYPT_VERIFYCONTEXT) provider get a per-process key
container made on first use and deleted at release (stubfix_ext.c; 242 leaked containers were found) - and
CryptCreateHash / CryptGetUserKey on such a handle go to that container (RSACryptoServiceProvider.SignData hashes on the
provider handle and signs with its key: CORE20 "crypto" got NTE_PERM until then); kexnt's own
shared-arena views answer VirtualProtect without calling Windows 98 (mem_ext.c).

## Build 147 - .NET native images (ngen) are generated and used

ngen ran (build 146) but stored no native image: "Failed to install image to native image cache", then every
assembly "NGen cannot proceed because Mscorlib.dll does not have a native image". Three causes, each proven with
KEXTRACE/crash notes of mscorsvw.exe and fixed:
- UnmapViewOfFile with an address inside a view (MapViewOfFile -> 84D9E000, UnmapViewOfFile(84D9E001)): NT unmaps the
  view that contains the address, Windows 98 wants the base (487) - the view leaked. mem_ext.c: on 487 the view's
  allocation base is unmapped.
- VirtualProtect on the program's own view of the new native image, made with MapViewOfFileEx at a requested address
  in the shared arena, was refused by mem_ext.c's "shared Windows DLL" rule (2026-11-01 address limits) (the file starts with MZ) -> 0x800701E7.
  shm_ext.c now records views at a requested address too; mem_ext.c own_view(): an address whose allocation base is
  one of the process's views is the program's own.
- FILE_SHARE_DELETE (sharedel_ext.c, new): mscorsvw writes the image through a handle opened with
  FILE_SHARE_READ|FILE_SHARE_DELETE, keeps it and MoveFileW's the file into the cache - NT allows renaming/deleting a
  file opened that way, Windows 98 says 5 (access denied). For handles a modern program opened with
  FILE_SHARE_DELETE: a MoveFile(Ex)W that fails with 5/32 copies the contents through the open handle and deletes the
  old name at the last close; a DeleteFileW that fails with 5/32 becomes a pending delete done at the last close.
Result: ngen install compiles and installs mscorlib.ni.dll, System.ni.dll, System.Xml... into
WINDOWS\assembly\NativeImages_v4.0.30319_32; .NET 4.8 programs load them (MSCORLIB.NI.DLL / SYSTEM.NI.DLL frames in
CORE20's log) and the suite passes. Remaining: ngen leaves its Temp copies ("Cannot delete file", cleanup only) and
compiles slowly (guest mostly idle while compiling); Task Scheduler (mstask.exe, a Windows 98 program) crashed once
during an ngen run.
Diagnostics: crash notes for refused VirtualProtect (address, size, allocation base, caller), for MapViewOfFileEx at
a requested address, and the share mode in failed CreateFileW notes.

## Build 146 - ngen no longer hangs (native CLR hosts are .NET processes)

The .NET 4.8 setup stopped at its native-image step: ngen.exe waited for mscorsvw.exe forever. Proven with the public
clr.pdb (OMAP-mapped; host only) on KEXHANG/KEXCRASH thread snapshots: mscorsvw's main thread was always in
LoaderHeap::RealAllocMemUnsafe -> ClrEnterCriticalSection -> CExecutionEngine::AcquireLock -> CrstBase::Enter, polling
TryEnterCriticalSection + __SwitchToThread; it advanced about one memory page every 1.6 s. That is the build 132
problem (CrstBase::Enter reads LockCount, NT: -1 = free, and spins its budget on a Windows 98-layout section) in
processes kexnt did not treat as .NET: the gate (gate_ext.c g_clr) knew only EXEs with a CLR header. ngen.exe,
mscorsvw.exe, aspnet_regiis.exe and other native hosts load the runtime themselves.
Fix: kex_LoadLibraryA/ExA (loader_ext.c) - when a modern process loads CLR.DLL / MSCORWKS.DLL / MSCORSVR.DLL, the gate
marks it a .NET process before the load (so the runtime's own sections get the NT layout) and arms the crash log and
the fault fixes, like for a .NET EXE.
Result: ngen install of one assembly 52 s (before: never finished); ngen executeQueuedItems 198 s; .NET 4.8 suite
108/108, .NET 3.5 suite unchanged, kextest 849/0.
OPEN: ngen produces no native images - storing mscorlib's fails with 0x800701E7 (VirtualAlloc commit refused in the
shared arena, 0x84E1C000, error 8); every later assembly then reports "Mscorlib.dll does not have a native image".
Programs run without native images (JIT). aspnet_regiis -u (removal) ends in a CLR fatal error in
StubHelpers::GetCOMIPFromRCW (COM interop, event 1023) and waits on an invisible message box; removal then rolls back.

## Build 145 - the .NET Framework 4.8 offline installer installs

NDP48-x86-x64-AllOS-ENU.exe /q now installs end to end on Windows 98 SE ("Final Result: Installation completed
successfully", Release 528049) and the installed 4.8 passes the .NET suite. Each step proven, each fixed:
- Setup.exe 5100 / IronMan::CInvalidXmlException: crashlog_ext now writes one line per C++ throw (type of the ThrowInfo's
  first catchable type + the strings the object points to). That showed the blockers of ParameterInfo.xml one by one:
  security-descriptor functions (nt61_ext: AddAce, GetAclInformation classes 1/2, MakeAbsoluteSD) and the Windows
  Installer service (stubfix_ext: OpenService("MSIServer") gives a handle; QueryServiceStatus(Ex), QueryServiceConfigW,
  StartService, ControlService, ChangeServiceConfigW answer for it - Windows Installer 2.0 is no service on 98).
- Authenticode with SHA-256 (authsha2_ext.c, new): Windows 98's WINTRUST/CRYPT32 know no SHA-256, so every item of the
  package failed its signature check. When WinVerifyTrust(WINTRUST_ACTION_GENERIC_VERIFY_V2, a file) fails, kexnt
  verifies the file itself, completely: the Authenticode digest of PE files (all bytes but CheckSum, the certificate
  directory entry and table), cabinets (the reserved-area rules) and MSI/MSP compound files (MsiDigitalSignatureEx
  pre-hash + every stream in name order, storages' CLSIDs; read directly - 4.8's packages use 4 KB sectors that 98's
  OLE32 cannot open); the PKCS#7 SignedData (messageDigest, RSA PKCS#1 v1.5 signature over the authenticated
  attributes, SHA-1/SHA-256); the certificate chain up to a root that is in the ROOT store (each signature checked,
  validity at the signing time, code-signing / time-stamping EKU); the RFC 3161 timestamp (imprint = hash of the
  signature, its own chain). Only a fully verified file is approved: the state handle then answers
  WTHelperProvDataFromStateData / WTHelperGetProvSignerFromChain with a real chain context (CertCreateCertificateContext
  certificates) and CertVerifyCertificateChainPolicy (BASE / AUTHENTICODE / Microsoft root) for that chain. A changed
  byte (tested: EXE and MSI) fails; unsigned files keep TRUST_E_NOSIGNATURE. KEXSETUP adds the public Microsoft Root
  Certificate Authority 2010 and 2011 certificates to the ROOT store (tests/msroot2010.h, msroot2011.h, thumbprints
  checked; removed at uninstall if KEXSETUP added them).
- PATCH= merge (slip_ext, build 132) error 1642: the 4 KB-sector package and patch are converted first, then merged.
- KB4019990 step (dism.exe): skipped by the setup when %windir%\System\D3DCompiler_47.dll has a version resource -
  the build 144 stub now has one (stubs/d3dcompiler_47.rc, "KernelEx-NG D3DCompiler_47 stub").
- Error 1311 "Source file not found: C:\WINDOWS\KEXMSI\netfx_full.mzz": the merged package went to %WINDIR%\KEXMSI,
  but 4.8's netfx_Full_x86.msi keeps its files in an external cabinet next to it. A package with an external cabinet
  (a Media row whose Cabinet does not start with '#') is now merged beside itself; fully embedded ones (.NET 3.5)
  stay in KEXMSI.
- aspnet_regiis.exe crash (dialog during install and removal): crashlog_ext names the import of a delay-load failure
  (c06d007e/c06d007f carry a DelayLoadInfo): NETAPI32 NetServerGetInfo, then NetUserModalsGet. gpa.c over all of
  webengine4.dll's delay imports listed the rest. Added: NetServerGetInfo (levels 100/101 for this computer: NT
  platform id, workstation), NetUserModalsGet/NetUserAdd/NetUserDel/NetUserSetInfo/NetUserChangePassword/
  NetLocalGroupAdd|DelMembers/DsEnumerateDomainTrustsW (ERROR_NOT_SUPPORTED: no NT account database),
  LsaRemoveAccountRights, WTSSetUserConfigA/W (wtsapi32), a loadperf.dll stub (Load/UnloadPerfCounterTextStrings:
  ERROR_NOT_SUPPORTED). aspnet_regiis -ir now finishes (exit 0); its log lists the parts 98 cannot have (ASPNET account,
  services through SetupAPI, performance counters, WMI).
- NetApiBufferFree frees only buffers kexnt handed out (tagged).
- The patched runtime: the real setup installs netfx_Full_x86.msi WITH netfx_Patch_x86.msp (the build 144 test install
  had used the bare MSI). The patched clr.dll imports ADVAPI32 SaferCreateLevel / SaferComputeTokenFromLevel /
  SaferCloseLevel - without them clr.dll did not load at all (LoadLibrary error 31; every .NET 4 program exited
  8007001f; KEXIMP under the Framework's WINXPSP3 mode lists it). nttoken_ext.c: tagged level handles; the computed
  token is NULL with SAFER_TOKEN_NULL_IF_EQUAL, else the placeholder token (98 has no tokens). bcrypt stub:
  BCryptGetProperty (STATUS_NOT_SUPPORTED). Harness lesson: runtests.sh now deletes each test's log first - it had
  reported the previous run's logs as passes.
Results: NDP48.EXE /q after a full removal -> "Installation completed successfully", Release 528049; .NET 4.8 suite
108/108 (exit codes 0, fresh logs), .NET 3.5 unchanged, kextest 849/0 (Trace off).
OPEN (not solved in 145, evidence kept):
- ngen.exe <-> mscorsvw.exe: with the patched runtime the setup's native-image step stops: ngen waits in its COM call,
  mscorsvw's main thread serves it inside clr.dll in a timed wait that keeps timing out (KEXHANG_ngen/mscorsvw.LOG;
  the VM is idle). Ending ngen.exe (Ctrl+Alt+Del) lets the setup finish successfully; programs run (JIT, no native
  images).
- aspnet_regiis -u during removal runs for minutes (first-chance HRException 0x80070485 from CLR probing WinRT apisets
  on every JIT); ending it lets the removal finish.
- kextest with Trace=1 froze the VM twice while loading its second kexnt.dll copy; with Trace=0 it passes.

## Build 144 - .NET Framework 4.0 and 4.8

.NET 4.0 (installed earlier) failed most of the suite (probes/dotnet built with the v4 compiler: probes/dotnet/v40/*.RSP,
BUILD.BAT into C:\T4; net40.cs = TPL/PLINQ/concurrent collections/dynamic/BigInteger/memory-mapped files/WF4). Each
cause proven (GPA.EXE import checks, KEXTRACE, probes), each fixed:
- System.Data.dll 4.0 (mixed mode) error 31: the .NET 4 GAC is WINDOWS\Microsoft.NET\assembly; its DLLs ran under the
  program's Default mode, which hides VerifyVersionInfoA. KEXSETUP rule *\MICROSOFT.NET\ASSEMBLY\* = WINXPSP3 (like
  the build 132 Framework rule).
- WPF 4 wpftxt_v0400.dll error 31: RPCRT4 I_RpcExceptionFilter, NdrAsyncClientCall, RpcAsyncInitializeHandle,
  RpcAsyncCompleteCall (rpc_ext.c; the font cache service cannot exist on 98 -> RPC_S_SERVER_UNAVAILABLE).
- WtsApi32.dll DLL_INIT_FAILED: KernelEx's copy refused GetVersionEx < 5 (rebuilt with GCC like uxtheme in 140:
  loads in modern programs) and kept a stack variable in its notification list (crash on unregister) - fixed.
  auxiliary/gcc_compat.h replaces common.h for that build; KEXSETUP installs it (WTSAPI32.ORG kept).
- Sockets: sock_ext recognised only MSCORWKS.DLL; .NET 4's runtime is CLR.DLL. .NET 4 gets AcceptEx & co. through
  WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) - Windows 98 answers WSAEINVAL for all of them (probe wsaext.c);
  kex_WSAIoctl hands out sock_ext's AcceptEx / GetAcceptExSockaddrs / TransmitFile in .NET processes.
- RSACryptoServiceProvider NTE_PERM: .NET 4 makes key pairs in a CRYPT_VERIFYCONTEXT handle; 98's providers refuse
  (probe crypgen.c). In .NET processes such a request gets a temporary key container (KexNG-eph-<pid>-<n>), deleted
  at the last CryptReleaseContext (CryptContextAddRef counted).
Result .NET 4.0: CORE20 25/25, NET35 10/10, NET40 13/13, WINFORMS, WCF 6/6, WCFHOST, SOCKIOCP 5/5, WPF 5/5, WPFSTEP 14/14,
XPS 4/4, WF 3/3. Open: CORE20 did not exit once in 6 runs (thread dump KEXHANG_core20.LOG, not reproduced).

.NET 4.8 (NDP48-x86-x64-AllOS-ENU.exe):
- Self-extractor: "Failed to extract all files out of box container #0" - its LZMA dictionary is 2^29; probe bigalloc.c:
  HeapAlloc(GetProcessHeap()) fails for 256 MB+ on 98 (heaps from Windows 98's HeapCreate too). bigheap_ext.c: kexnt
  routes HeapAlloc/HeapReAlloc/HeapFree/HeapSize for modern programs to the previous implementation (kexbasen's jemalloc
  heaps - calling Windows directly broke every CRT heap: R6027) and serves refused process-heap blocks >= 128 MB from
  VirtualAlloc (table lookup only while such blocks exist).
- Setup.exe error 31: _strtoui64 (MSVCRT), NtQuerySystemTime (NTDLL), UuidCreateSequential (RPCRT4) - nt61_ext.c.
- KEXSETUP: *\NDP48*.EXE = WIN7 (its Setup.exe blocks < 6.1 SP1; a child without a rule inherits its parent's - probe
  verchk.c); the build 124 module rule *\SETUPENGINE.DLL = WINXPSP3 is retired (it pinned 4.8's engine to XP).
- Setup.exe still ends with 5100 before writing a log: SetupEngine throws IronMan::CInvalidXmlException (KEXCRASH +
  ThrowInfo); the XML files parse with MSXML 3 (xmlchk.js). OPEN. The package's netfx_Full_x86.msi installs with
  MsiInstallProduct from a modern program (probes/msiinst.c, msicompat) once the language folders (eula.rtf) are beside it
  (probes/unpack.c moves them in one transfer): Version 4.8.03761, Release 528049. During it aspnet_regiis.exe crashes
  (WEBENGINE4.DLL delay-load procedure missing; ASP.NET/IIS registration) and ngen waits for the NGEN service (none on
  98) - closing it lets the install finish.
- Runtime imports added (gpa.c over clr/clrjit/mscoreei/WPF/System.Data/VC runtime): AddAccessAllowedAceEx,
  IsTokenRestricted, GetNLSVersionEx, InterlockedCompareExchange64, WerSetFlags, QueryActCtxW, GetAddrInfoW,
  FreeAddrInfoW, GetNameInfoW, WSAPoll, IsProcessDPIAware, IsWinEventHookInstalled (UIAutomationCore), and from clr.dll's
  delay imports CoGetObjectContext / CoGetContextToken (a context object per apartment; IContextCallback runs the
  callback in place - without it RCWs for UI Automation objects failed), CLSIDFromProgIDEx, CoCreateInstanceFromApp.
- LCMapStringEx / CompareStringEx refused a non-zero sort handle; .NET 4.8 passes the culture's (KEXTRACE 00446aa0) ->
  String.ToUpper(culture) threw E_INVALIDARG in every type initializer. Accepted (one sorting table per locale on 98).
- WPF 4.8 delay-loads D3DCOMPILER_47.dll (c06d007e in its render thread): stub DLL (stubs.txt, D3DCompile E_FAIL); its
  Direct3D path then fails (0x88980406), software rendering works -> KEXSETUP sets WPF's own
  HKCU\Software\Microsoft\Avalon.Graphics DisableHWAcceleration=1 when the user has no value (removed at uninstall).
- Diagnostics: Trace=1 now arms KEXCRASH/KEXTRACE in every modern process (crashlog_ext kex_trace_wanted).
Results: .NET 4.8 suite 108/108 checks (all eleven tests), .NET 3.5 unchanged, kextest 847/0.

## Build 143 - LocalPrintServer (System.Printing)

new LocalPrintServer() threw PrintServerException "The parameter is incorrect" (error 87). Proven with probes/prtsrv.c
and KEXTRACE (spool lines):
- System.Printing opens the local print server with OpenPrinterW(NULL). Windows 98's WINSPOOL has no server handle:
  OpenPrinterA/W(NULL) -> FALSE, 87 with every PRINTER_DEFAULTS.
- GetPrintQueues then calls EnumPrintersW(PRINTER_ENUM_LOCAL, "\\<computer>", level 1, then level 2). Windows 98's
  EnumPrintersA accepts that name. KernelEx's EnumPrintersW (kexbasen) answered the size query with 87 when a printer
  exists (its HeapFree(NULL) sets 87 on 98) and with 4294967212 bytes when none does.
- Level 4 (used by programs for a fast list) is refused by Windows 98 (error 50).
spool_ext.c (routed through WINSPOOL.DRV, modern programs only):
- OpenPrinterW NULL/empty name -> kexnt's local-server handle; ClosePrinter accepts it. Other names unchanged.
- EnumPrintersW: EnumPrintersA (flags/name in ANSI) converted to W here - levels 1, 2 (strings + DEVMODEA->W,
  no security descriptor), 5, and 4 built from level 2. NT size rules (ERROR_INSUFFICIENT_BUFFER with the size;
  no printers -> TRUE, 0 bytes).
Test printer for the VM: probes/addprn.c adds "KexTest Text" (Generic / Text Only on FILE:) from TTY.DRV/TTY.HLP
(Windows 98 CD, DRIVER16.CAB) placed in C:\WINDOWS\SYSTEM.
Results: XPS 4/4 (LocalPrintServer lists "KexTest Text"); .NET suite unchanged; kextest 845/0.

## Build 142 - Windows Workflow Foundation (WF 3.0)

WorkflowRuntime failed in three proven steps (probes dacl.cs, wfpinv.cs, perfctr.cs, pcinst.cs in probes/dotnet):
- NullReferenceException in DebugController.InitializeProcessSecurity: GetKernelObjectSecurity(DACL) returned a
  descriptor with a NULL DACL (probe dacl.cs: "DACL null"). secsid_ext.c now adds, for .NET processes
  (kex_gate_is_clr), a DACL with one ACCESS_ALLOWED ACE for Everyone (S-1-1-0, 0x001FFFFF) - "1 ace(s)".
- Win32Exception 1010 from PerformanceCounter: Windows 98 has no HKEY_PERFORMANCE_DATA. ntreg_ext.c hooks
  RegQueryValueExW (kexnt_targets.txt) for modern programs only; HKEY_PERFORMANCE_DATA goes to a small emulation,
  everything else to ADVAPI32's own RegQueryValueExW:
  - perf_scan: Services\*\Performance keys whose Library is netfxperf.dll (the .NET counter categories, written by
    their installers). A category without "First Counter" (lodctr never ran on 98) gets First/Last Counter/Help
    from HKLM\Software\KernelEx\KexNG\PerfNextIndex (start 2000), written back, as lodctr would.
  - "Counter 009"/"Explain 009"/"Help" -> REG_MULTI_SZ index tables (size query with a NULL buffer returns the size).
  - "Global" or index lists -> a PERF_DATA_BLOCK with one PERF_OBJECT_TYPE + counter definitions per selected
    category and no instances (counters read 0; "Costly" -> none).
  PerformanceCounterCategory.Exists/IsCustomCategory now succeed; WF creates its counters.
- The WF probe used public fields for output parameters; WF only reads public properties (KeyNotFoundException in
  the probe's own handler) - probe fixed.
Results: WF 3/3 (one-activity workflow, 50 While/IfElse/Delay workflows on the default scheduler, manual scheduler).

## Build 141 - Windows Imaging Component (WIC)

WPF's RenderTargetBitmap / encoders failed: only KernelEx-NG's stub windowscodecs.dll (WICConvertBitmapSource) exists.
- The real WIC 1.0 (WIC_x86_enu.exe inside the .NET 3.5 SP1 setup, an XP update.exe package) refuses Windows 98
  (exit 0x20000008, no log). Its "/x:<folder> /quiet" extract mode works on 98. Windows 98's SETUPAPI cannot read its
  LZX:21 cabinet (SetupIterateCabinet offered 0 files - measured), so KEXSETUP uses the package's own extractor.
- KEXSETUP wic_install: WIC_x86*.exe next to it or in WIC\ -> /x: into %TEMP%\KEXWIC -> windowscodecs.dll,
  windowscodecsext.dll, wmphoto.dll, photometadatahandler.dll to SYSTEM (replacing only a missing DLL, our stub, or one
  it put there: "wic:" lines in KEXNG.LST) -> SetupInstallFromInfSection(SPINST_REGISTRY) of update_winxp.inf's
  ProductInstall.GlobalRegistryChanges.Install (InstallHinfSection showed "Installation failed." boxes).
- KEXIMP on the WIC DLLs (Windows 98 mode): MSVCRT ??_U@YAPAXI@Z, _aligned_malloc/_aligned_free, _vscwprintf, _wtof;
  OLE32 HICON_UserFree/Size/Marshal/Unmarshal - added to kexnt (msvcrt_ext.c, sysdll_ext.c).
Results: WPFSTEP 14/14 (RenderTargetBitmap pixel FFFF0000), WPF 5/5 (PNG), XPS 3/4.

## Build 207 (not released yet) - Basilisk/Mypal in the Windows 10/11 modes
- Symptom: Basilisk dies at start in every KernelEx mode that reports Windows 10 or later ("invalid page fault in
  UCRTBASE.DLL", EIP ucrtbase+a9608 = `mov eax,[edx+0FE8h]`, EDX = fs:[18h]); Windows XP SP3 and 8.1 modes ran.
- Cause (disassembly of the 10.0.26100 ucrtbase shipped with Basilisk + reproduced in a clean VM): ucrtbase asks
  VerifyVersionInfoW(>= 10.0) once at start (+7e5ba, flag at +42f4). Yes -> its per-thread data pointer lives in the
  Windows 10 TEB field ReservedForCrt at TEB+0FE8h (+a95ef returns &TEB+0FE8h, +a9601 reads it) instead of FlsGetValue.
  Windows 98's thread block is far shorter: the read faults (or, when the next page happens to be mapped, returns garbage:
  ucrtbase+3f808 in one run). Same cause as the Temurin 17 case in kexver.c (java9_process), which dodged it with Win 8.1.
- Fix (kexver.c ucrt_teb_probe): in profiles >= 10.0 the VerifyVersionInfo call made BY a module named ucrtbase*.dll and
  asking for major >= 10 answers "no" (error 1150); the program and all other modules still see Windows 10/11. ucrtbase
  then takes its FlsGetValue path, exactly as on Windows 8.1.
- Probe probes/ucrtver.c (EXE sees VerifyVersionInfoW(>=10)=1 in WIN11, CRT thread errno works).
- Verified in VM 98g: b206 + WIN11 rule = crash; fixed build: Basilisk draws a page in WIN11, WIN10_21H2 and WINXP modes
  (rules are read at boot: reboot after changing one); kextest 864/0.

## Build 211 - Mypal 78 audio clock - kexaudio render queue and IAudioClock
- Symptom (real PC, Windows 98 SE, SoundMAX AC'97): Mypal 78 played 40 s clips WITH audio in 52-63 s; the same
  clips with the audio track removed in 40.3 s. Gecko's playback clock follows cubeb's WASAPI stream, i.e. kexaudio's
  IAudioClock. Stereo 44.1/48 kHz and audio-only files ran slow too; 6-channel decode was not the cause.
- Cause 1 (KEXAUDIO.LOG statistics + probes/wrate.c, a plain Windows 98 program): the device took only 30720 frames/s
  of a 48 kHz stream (64 %, = the 1.56x slowdown). The driver completes waveOut blocks in bursts about every 62 ms and
  stalls (audible gaps) unless about 200 ms is queued: 4 x 20 ms 30720/s, 8 x 20 ms 44147/s, 10 x 20 ms 47989/s, 4 x 50
  ms 48000/s; 44.1 kHz the same. kexaudio kept 4 x 20 ms in flight. WAVE_FORMAT_DIRECT is refused there (INVALFLAG), so
  kexaudio uses the wave mapper.
- Fix 1: the render queue starts at 80 ms and grows by 60 ms (up to 500) when waveOutGetPosition advanced < 95 % of
  real time in two one-second windows in a row (not the first after Start), counting only windows in which the program
  was ahead (its ring full at least once) and the device queue never ran empty. Gecko's own buffer is only 80 ms, so
  after each driver burst the device queue dips to 2 blocks - a "queue at least half full" test never fired. Under
  heavy CPU load (720p) the driver loses a lone second now and then at any depth (380/440 ms too) and draining streams
  stall on their short queue: single windows, hence "two in a row" and "ring full" (without them it climbed to 500).
  The depth is shared by all processes (section KXAUDIO_QDEPTH) and saved as HKLM\Software\KernelEx\KexNG
  "AudioQueueMs". Real PC from scratch: 80 -> 140 -> 200 ms within 6 s, 260 during 480p VP9, then stable.
- Cause 2 (dropped frames after fix 1: 480p H.264 with audio 293-370 of 1202, no-audio copy 3): IAudioClock::
  GetPosition = played + progress inside the oldest block not marked done, capped at the block length. The driver
  marks blocks done in bursts well after playing them, so the cap always applied: the clock sat at played + 960, 117 ms
  behind waveOutGetPosition, moving in ~60 ms steps. Fix 2: the position is waveOutGetPosition itself, kept between
  played and submitted (it moves 48 frames per ms on this driver once the queue is deep enough).
- Real-PC result (unmuted, D3D9 layer on, 1202 frames each): all clips with audio 40.1-40.9 s (the first clip after an
  empty AudioQueueMs 42.5 s); dropped H.264 360/480 1-6 / 0-1 (no-audio copy 2), stereo 44.1/48 kHz 0-2, VP9 360 0-5
  (2), H.264 720 211-310 (72), VP9 480 279-395 (177) - the last two are CPU-bound, audio costs ~10 % CPU there.

## Build 213 - WriteFile at the end of the file (Java append mode)

- pipe_ext.c kex_WriteFile_0: an OVERLAPPED with Offset and OffsetHigh both 0xFFFFFFFF means "write at the end of the
  file" on NT, also on a handle opened without FILE_FLAG_OVERLAPPED. Windows 98 refuses OVERLAPPED on disk files, and our
  fallback took the -1/-1 as a position: SetFilePointer failed with ERROR_INVALID_PARAMETER. Java 8 appends that way
  (FileOutputStream(f, true), FileWriter(f, true)): "java.io.IOException: The parameter is incorrect", nothing written.
  Now it seeks to the end under the file position lock; the read-only views (fview_ext.c) and the position check get the
  real offset, the program's OVERLAPPED keeps its -1.
- Checked: kextest [zero grow] writes twice at the end with the pointer elsewhere; a Java 8 test (FileWriter,
  FileOutputStream and Files.write APPEND) fails on build 211 on a real Windows 98 SE PC and passes in the VM with this
  change on Java 8u181 and 8u513.
- probes/hostname.c: time of gethostname / gethostbyname(own name). Written for Minecraft 1.12.2's world start, which
  waited 80-100 s in Java's getLocalHostName while another thread's DNS lookup of a dead server hung; alone both calls
  take under 40 ms, as a 4.0 and as a 6.0 program.

## Build 216 - Microsoft Edge 159; Google Chrome's own update

- Sandbox switch: with KexNG\SandboxEnforce absent (the default) Google Chrome 159 ends ~3 s after its shortcut and Edge 159
  loses its GPU process ("SetProcessMitigationPolicy failed with Policy: 3", then 8 - Edge CHECKs them). kexnt refuses policies
  it does not enforce, so both need SBXON.REG or --no-sandbox. Decided: the switch stays off by default and this is documented.
  Browser tests must name the switch state; earlier results came from a disk that had it on.
- Edge setup chain: MSI -> MSIxxxx.TMP -> MicrosoftEdgeUpdate.exe /install -> /handoff -> MicrosoftEdge_X86_*.exe -> setup.exe.
  - gate_ext.c: an EXE custom action (TEMP\MSIxxxx.TMP) runs with the configuration of the process installing the package.
  - peb_ext.c: the fs:[30h] rewrite covers modules of subsystem 5.x too (KexNG\PebPatchXP=0: Vista+ only; probes/pebxp.c).
  - "open"/"runas" of an .exe goes through CreateProcess (Windows 98's ShellExecuteEx refuses long parameters;
    KexNG\NoShellExecCreate=1: old; probes/shexe.c).
  - NtOpenFile/NtCreateFile names relative to a folder handle (Edge's "staged package guard" -> 317; probes/ntrel.c).
  - authsha2_ext.c: certificate signatures with SHA-384/512. stdmarshal_ext.c: OLE32 CoGetStdMarshalEx.
  - nttoken_ext.c: ImpersonateSelf / ImpersonateLoggedOnUser / SetThreadToken mark the thread while the token layer is off, so
    OpenThreadToken gives the placeholder token instead of ERROR_NO_TOKEN (0x80004005; probes/impself.c).
  - token_ext.c kex_CheckTokenMembership: with the token layer off it answers from the groups GetTokenInformation reports;
    KernelEx's stub said TRUE for every SID, so Edge took itself for Local System and quit with code 1002.
- appcont_ext.c (sandbox on): package SIDs, profiles, lowbox tokens, SECURITY_CAPABILITIES at process start, the AppContainer
  pass of the access check. Edge's page processes run in one (probes/appcont.c).
- lstrcmpW, lstrcmpiW, lstrcpynW are stubs in Windows 98's KERNEL32: kexnt has its own. Thread exit order as on NT: FLS
  callbacks, TLS callbacks, then static TLS is freed.
- gdiguard_ext.c: DefWindowProc for WM_SETTEXT / WM_NCACTIVATE of a window with its own title bar does not paint Windows 98's
  caption (probes/ownbar.c).
- loader_ext.c bigdata_load: Windows 98 maps LOAD_LIBRARY_AS_DATAFILE files into the shared arena (largest free block 180 MB
  with Chrome running, 686 MB after a restart). Chrome's setup.exe loads its 443 MB update package so -> error 8. After that
  error the file is read into private memory, handle = address + 1 (res_ext.c reads the resources, kex_FreeLibrary frees it).
  It costs commit memory of the file's size (probes/bigdata.c: 750 MB passes where Windows refuses).
- fpath_ext.c, moving the file of a running program (NT renames it, Windows 98 refuses): MoveFileEx copies it; for the moving
  process the old name P counts as gone (DeleteFile TRUE, attributes "not found"), WININIT.INI deletes P at the restart. Moving
  Q to P leaves Q in place and adds P=Q; moving back takes the entries out. Another process that moves the in-use P while a
  replacement waits gets error 5 (else Chrome would swap and restart itself without end). Section [kexng] of WININIT.INI marks
  our entries: a new file moved / copied to P takes them out. KexNG\NoMoveRebootDelete=1: none of it (probes/mvswap.c, mvself.c).
  Chrome's update: setup.exe --rename-chrome-exe swaps new_chrome.exe in this way; both version folders stay until the restart.
- kexsetup.c: Chrome's Active Setup helper chrmstp.exe has the WIN10_21H2 rule; without it crashpad did not make its first pipe
  inheritable and the crash handler died with an error box at the first logon.
- Freeze seen once, Microsoft's FIOLOG.VXD (Task Monitor's launch log, WINDOWS\APPLOG): it wrote through a log-file record that
  had been freed and reused; VFAT waited forever holding its global lock. Who freed it is NOT known.
- Open, probably the same damage: once, IFSMGR (VxD 04 + 2F75) faulted at a restart on an open-file table entry whose memory was
  already freed. The slot table (C0039728) had 668 free counted, 667 zero slots = one ring-0 double free. One spontaneous reset
  under browser load is unexplained. Counts are exact after single runs of Chrome, Edge, Chromium and kextest: a rare race.
- ntproc_ext.c NtSuspendProcess: holds all of kexnt's machine-wide mutexes and the junction table's spin lock while it suspends.
  Crashpad's handler had suspended a thread that owned KXTOKEN_LOCK and then needed it: every modern program hung. Windows 98
  also hands a released mutex to a suspended waiter, so these mutexes are only taken with kex_xlock (try + Sleep, never a queue);
  use it for any new one, and add its name to the list there (probes/susplock.c: 10 hangs in 10 rounds before, 0 in 1000 now).
- kex_xlock / kex_xunlock also raise KERNEL32's "must complete" count while a mutex is held (kex_mc_enter/leave: _EnterSysLevel and
  _LeaveSysLevel, ordinals 97 / 98, on a private record; self-tested once), so Windows postpones suspending or terminating the owner.
  Before: a terminated thread that owned KXTOKEN_LOCK waited for its loader lock before Windows gave its mutexes up, the loader
  lock's owner polled for KXTOKEN_LOCK, and every modern program hung (probes/termlock.c). The junction table's spin lock and its
  loading step are protected the same way. Always pair kex_xlock with kex_xunlock, never with ReleaseMutex.
- Lock order: the loader lock comes BEFORE kexnt's mutexes, because kexnt's DLL_THREAD_ATTACH / DETACH take KXTOKEN_LOCK under it.
  So nothing that may want the loader lock (GetModuleHandle, GetProcAddress, LoadLibrary, kex_prev_impl) while one is held.
  NtSuspendProcess broke this in its first call per process (looking OpenThread up); each_thread_prepare now does it before
  (probes/suspfirst.c: the faulty build hangs in its first rounds, now 40 of 40 pass).
- mem_ext.c query_ex / protect_ex: 98 SE's VirtualQueryEx and VirtualProtectEx read the process's first thread (record +50h, list
  head) without a null check: on an ended process they crash holding KERNEL32's global lock (Crashpad's handler, then the handler's
  TerminateProcess(self) wants the Win16 lock: deadlock). kexnt takes that lock first (_EnterSysLevel, ordinal 97; re-entrant),
  looks at the list, refuses with error 5. probes/vqdead.c; a query loop without any pause starves the other process on native
  Windows 98 as well (probes/vqrace.c).
- time_ext.c GetLocalTime / GetSystemTime / GetSystemTimeAsFileTime (and the base of the precise time): Windows 98 calls DOS
  (INT 21h 2Ah, 2Ch) while it owns KERNEL32's global lock. At shutdown CONFIGMG owns the VMM's critical section and waits for that
  lock: deadlock, black screen. kexnt's clock is base + GetTickCount, compared once a second with DOS's clock through VWIN32's
  DeviceIoControl (no KERNEL32 lock). 28,000 -> 9.3 million calls a second in a VM. kexnt_common.h redirects kexnt's own calls;
  a file without that header has to do it itself. A sandboxed process cannot open VWIN32 (KXSBX.VXD): it asks Windows once a minute.
  probes/timehang.c running while Windows restarts: before 3 of 3 hung, now 3 of 3 restarted.
- token_ext.c MapGenericMask: Windows 98's does nothing. With the sandbox on, Chromium's access check of its own chrome.exe then failed
  **Folder grants for AppContainers (2026-12-23).** FAT keeps no descriptors, so files have one fixed descriptor (`sd_fixed(6)`: AppContainers read and execute). What a program adds with `SetNamedSecurityInfo` for a package or capability SID is now recorded (token table, `TGRANT`, for as long as programs using the table run), reported by `GetNamedSecurityInfo` and honoured by the path checks (`kex_tok_check_path`: CreateFile, DeleteFile, MoveFile, CreateDirectory) for exactly the tokens that hold that SID; entries inherited by files and folders cover the subtree. A sandboxed caller cannot set any (ERROR_ACCESS_DENIED). KXSBX.VXD (version 2) gets the same folders: write paths ending in a backslash at the registration, later ones through IOCTL 9 from the process that sets them - refused for a registered caller. A right granted to the container by name is not taken away by the integrity label, as NT programs rely on. Windows 98's `BuildTrusteeWithSidW` is an empty stub: Chromium's entry had no SID and became one for Everyone; the trustee helpers are real now (`sec_ext.c`), and REVOKE/SET/DENY_ACCESS replace old entries. Result: Chromium's network service runs in its sandbox and keeps cookies and cache; the first page loads by itself (0 of 8 before, 6 of 6 now). Probes: `appcont.c`, `mapgen.c`, `sbxvxd.c`.
  (GENERIC_READ | GENERIC_EXECUTE not mapped -> error 1360), the network service was not started, and the first page stayed blank
  until F5 ("Network service crashed or was terminated" in Chromium's log). probes/mapgen.c.
- Open: one hang where KERNEL32's lock had been released once too often (recursion -2, no owner, 113 waiters). Culprit unknown.
- token_ext.c kex_tok_on: SandboxEnforce not set (the default) = on for Google Chrome and Microsoft Edge (exe name + folder, short
  names resolved), off for everything else; 0 = off, 1 = on for every modern program. Both browsers fail without it. All users of the
  switch go through kex_tok_on. DEFAULTS.REG deletes the value.
- setup.exe --uninstall of Edge ends with 93 ("Browser/WebView is sticky, uninstall not allowed"): Edge's own rule, not ours.

## Build 218 - PEB reads in XP programs, errors while a program ends

- peb_ext.c: the fs:[30h] rewrite for subsystem 5.x (build 216) searches the program file only, no longer every DLL made for XP. The search of all modules
  made PowerPoint 2010 fault on kexnt's own pages after a forced end of the one before (page not readable at kex_veh_entry): build 215 0 of 64 starts,
  216 14 of 30, 217 16 of 60, now 0 of 158. ngen.exe did a third to a half of its work in the same time (assemblies in 150 s: build 215 111, 217 43,
  now 111). KexNG\PebPatchXP=2: all modules, as in 216 and 217; 0: Vista+ only.
- crashlog_ext.c unhandled_wrapper / threadterm_ext.c kex_ct_exiting: an exception on the thread that is in ExitProcess is not given to the program's filter
  (NT catches it around each DllMain in LdrShutdownProcess). It returns EXCEPTION_EXECUTE_HANDLER and Windows 98 finishes ending the process
  (probes/exitdet.c modes 0-8). Access 2010 with a database: OLEAUT32's DllMain reads memory given back already; Office's filter then enters a deleted
  critical section, which faults again, about 310 times until the stack is used up; the process stayed with the loader lock.
- crashlog_ext.c rep_in: a report never waits for its own lock again (a fault inside a report came back on the same thread) and gives up after 2 s.
- pipe_ext.c g_async / fview_ext.c SetEndOfFile: data loss. Windows 98 has no transfer at an offset; kexnt moves the file pointer, which all copies of a handle
  share. On NT a handle opened with FILE_FLAG_OVERLAPPED keeps its pointer. Outlook 2010 sets the pointer of its .pst to the new size and calls SetEndOfFile while
  another thread writes through a copy of the handle: the file was cut at that thread's position and later filled up with zeros (trace: 513 of 1058 writes lost,
  all behind the cut, all others there). The pointer is put back after each transfer at an offset (handles opened overlapped and their copies in the process),
  SetFilePointer(Ex) on them waits for a transfer under way, zero-fill + SetEndOfFile are one step. probes/growrace.c, kextest test_asyncpos.
  Not covered: a copy of the handle in another process.
- shm_ext.c second_handle / fpath_ext.c kex_fpath_mapped: Windows 98 destroys a program's file handle when two mapping objects made from it both have a view and
  the second is given back; the file stays open inside Windows (DeleteFile error 5, no exclusive open) until Windows is restarted. Same with KERNEL32's own
  functions (probes/growmap.c modes N). Each further writable mapping of a handle is made from a file handle of its own now, closed right after
  CreateFileMapping. Outlook 2010 grows the journal of its mail file that way: 80040111 at the next start after a fetch. kextest: test_growmap.
- Outlook 2010 answers WM_QUERYENDSESSION with 0 while one of its dialogs is open (window mspim_wnd32): not a KernelEx-NG fault, same on build 215.

## Build 219: Microsoft's small Edge installer (MicrosoftEdgeSetup.exe)

Build 218 crashed in msedgeupdate.dll at 1817ae06 (EAX=103h); build 216 had only been tested with the MSI. In the order in which they stopped the installer:
- peb_ext.c eligible(): DLLs of subsystem 5.x are searched again when their linker version is 14 or higher. The C runtime of Visual Studio 2015 and later
  reads the PEB (process end policy); none of Office 2010's 226 files for XP and none of .NET 2.0/4.0's is that new. PebPatchXP keeps its values.
- stdmarshal_ext.c handler_inner(): CoGetStdMarshalEx(SMEXF_HANDLER). The inner object has to be the proxy side of the remote object. OLE32's
  own class factory (DllGetClassObject) makes one for aggregation: IMarshal and 0000001b (identity), fetched once during set-up, because
  OLE32 counts its owner up and down and an ATL wrapper still has the count 0 there. 00000021 (one method: the inner object's own interface
  for an IID) is ours. probes/aggstd.c, probes/comsvcq.c.
- svcrun_ext.c kex_svc_com_create(): a service process that ends while its class is asked for is started once more.
- gdiguard_ext.c: CreateWindowEx, CreateDialog*, DialogBox* with a data-file module (base + 1) as instance get the program's handle, dialogs
  named in such a file are read by res_ext.c; text_held(): SetWindowTextW, SetDlgItemTextW, WM_SETTEXT = TRUE when the window has the text
  (probes/dlgtext.c). CreateCompatibleBitmap is black at every size; metafile records 2..6 refused with error 87 are drawn directly
  (probes/emfpic.c: same counts as Wine).
- winhttp.c WinHttpCrackUrl(): without a request for the extra info "?..." stays with the path (probes/crackq.c).
Open: the updater starts Edge through Explorer (IShellWindows, desktop window); Windows 98's answers "not found" (0x80070490).

## Build 221 - programs no longer wait for Windows 98's DHCP driver
- Symptom (real PC, Windows 98 SE): about one start in five of Chromium showed an empty window or none for one to two minutes; Mypal 78's
  content processes the same once (see "Not this bug" in the pipe close section). Never in the VM - until it got a second network card.
- Cause: IPHLPAPI.DLL imports IPCFGDLL.DLL, whose DllMain asks the driver VDHCP for the DHCP data (DeviceIoControl code 1). VDHCP does not
  answer while it looks for a DHCP server for an adapter that has none (AddressType 1, address 169.254.x). Measured with a plain Windows 98
  program and no browser (probes/gaistall.c 1 400): 65 s and 115 s, some 350 s apart, else 11 ms. New threads of the program wait as well
  (loader lock). VM: the same with a second QEMU network card on a socket nobody answers.
- Fix (net_ext.c): in modern programs the DLL entry hook (veh_ext.c) points IPCFGDLL's one import of DeviceIoControl at kexnt before its
  DllMain; code 1 is answered from Services\\VxD\\DHCP\\DhcpInfoNN, where VDHCP keeps the same data, in the driver's layout. Everything else goes to the
  driver, and so does code 1 when there is no DhcpInfo key. A KernelEx module rule cannot do it: IPCFGDLL is bound, its imports are never resolved.
- Checked: probes/vdh.c as a Windows 98 and as a modern program: same bytes with one adapter; with two the order differs (driver: binding order,
  registry: DhcpIndex), GetAdaptersInfo / GetNetworkParams the same. probes/vdhleak.c: a Windows 98 program running at the same time keeps
  KERNEL32's address in that import slot. VM with the second card: Windows 98 program stuck, modern one not (gaistall side by side).

### Ending a job does not wait for a stuck process; the OpenGL layer is told before a hard end

Two consequences of one situation. Chromium's network process ends itself when the browser closes; when one of its threads is inside Windows 98's
DHCP driver at that moment, Windows cannot take the process apart until the driver returns (a minute and more).

- `job_ext.c kill_members` waited 2 s in `kex_term_other` and 2 s more for every such process, one after the other. Chromium's sandbox broker ends all
  its jobs at the close and is given 5 s in all; then the browser ends itself with TerminateProcess, exit code 7014 (SBOX_FATAL_BROKER_SHUTDOWN_HUNG).
  Now all members are ended first and the waits share 1.5 s per job; a process that had already ended itself (process database +20h, bit 28, as in
  `kex_proc_ending`) gets 0.1 s, and nobody waits for its thread creation mutex any more. NT does not wait at all.
  Test: `probes/jobstuck.c` (needs an unconnected second network card): 4.0 s before.
- TerminateProcess runs no DllMain on Windows 98. ATI's OpenGL driver gives video memory back only there, so it stayed lost until Windows was
  restarted. `loader_ext.c kex_gl_ending` calls the export `GfxExEnding` of the DLL named by KexNG\OpenGLLayer, if that DLL was loaded and has it,
  right before the process ends itself (`kex_TerminateProcess`, and `job_ext.c watch_owner`).
- After build 221: the same when another process ends it (Chromium's crash handler ends the crashed browser from outside, code 80000003). A process that got a layer
  keeps a thread waiting for the event `KXGL_<Windows 98 process id>`; `kex_term_other_ms` calls `kex_gl_ask`, which sets it before TerminateProcess and
  waits for `KXGD_<id>` or the end of the process, 1.5 s at most. The thread never ends: Windows would call the driver's DllMain once more after it has
  cleaned up, and ATI's faults then. Only for programs KernelEx-NG serves on both sides; Ctrl+Alt+Del does not ask. Test: `probes/glask.c`.
- Build 224: `kex_SwapBuffers` tells the layer. `GfxExShowing(HDC)` first; after the glass shape is made, `GfxExShow(HDC)`, and if that returns TRUE the layer has
  put the picture on the screen itself and SwapBuffers is not called. ANGLE shows its windows through GDI, past the layer; GfxEx draws menus and bubbles without
  buffers of their own, because ATI's Windows 98 driver has room for ten windows in a process. Only when the layer exports both.
- After build 221: `layered_ext.c coarser`: the round corners of glass windows (menus, bubbles drawn with the card) have about half as many steps, cut in by at most
  2 pixels. ATI's driver shows a film under such a window once for every rectangle of the visible part.
- `loader_ext.c layer_pick`: the environment variables `KEXNG_OPENGLLAYER` / `KEXNG_D3D9LAYER` (full path of the layer DLL) go before the registry
  values. A starter can so give a layer to one program without a machine-wide value that has to be taken back at the right moment.

## Build 220 - sandbox support on by default
- token_ext.c kex_tok_on: SandboxEnforce not set = on for every modern program (216 to 218: Google Chrome and Microsoft Edge only). 0 = off.
  Every Chromium-based program needs it; found with Steam's steamwebhelper.exe (failed CHECK right after looking for --no-sandbox).
  A Windows 98 program never has it, also with a modern DLL inside (kex_gate_modern).

## Build 220 - kextest's blue screen 0E at VWIN32(05) + 00002363
- Seen in 7 of 26 full runs of kextest (build 218 and later code, sandbox support on or off), at [DirectWrite] where the test's window was seen.
- Caught with a debugger (hardware breakpoint on VWIN32's lock entry, stop when the lock's memory is not there): a thread ends, VWIN32 frees the
  list at thread record + 208h, and that field held a pointer to DWRITE.DLL's thread-local data. 208h is where slot 94 of the thread's TLS array
  would be; Windows 98 has 80 slots (record + 90h to 1CFh).
- Cause: tls_ext.c took the slot with TlsAlloc. kextest loads a second kexnt.dll (its own copy), whose TlsAlloc is the first one's kex_TlsAlloc:
  KernelEx's extended slots, 80 and up. DWRITE.DLL got 94, and existing_threads wrote its data into the record of every other thread. Whether one
  was alive just then was chance.
- Ordinary programs have one kexnt.dll and got Windows' own slots: 41627 set-ups in the logs of Chromium, Edge, Steam and others, highest slot 52.
- Now: kex_tls_native_alloc (KERNEL32's own TlsAlloc, then kexnt's reserve), TlsAlloc only if both have none; nothing is ever written for a slot
  behind the array. kextest [DirectWrite] keeps another thread waiting and compares its record before and after the load: build 218 fails there in the
  first run tried (offset 208h). The slot number alone shows nothing: the second kexnt.dll sets the DLL up again with a proper one. probes/tlsrace.c.

## Build 220 - two faults behind Steam's games
- Visual C++ 2008 runtime setup (9.0.30729.5677), "R6009 - not enough space for environment": its install.exe has Microsoft's Layer for Unicode
  linked in. That asks for "ntdll.dll", reads the export table itself and takes LdrUnloadDll as "this is NT"; the facade of build 131 has it. Then W
  functions came straight from Windows 98's KERNEL32 (GetEnvironmentStringsW = NULL). ntfacade_ext.c mslu_query: the query is recognised by its
  constant ("ntdll.dll" directly followed by "LdrUnloadDll", the same bytes in UNICOWS.DLL) and gets Windows 98's NTDLL. kextest [NT service stubs].
- Stack overflow in glew32.dll (Geometry Dash 2.204) and steam_api.dll (Plants vs. Zombies), 13676 times the same return address: Steam loads its
  overlay into a game before the game's own DLLs are started, the overlay starts a thread, and Windows 98 sends DLL_THREAD_ATTACH to every DLL, also to
  those that have not had DLL_PROCESS_ATTACH. Visual C++ 2005's C runtime then calls itself for ever. NT never sends it. veh_ext.c not_ready holds the
  notice back while flag 8 of the module's record (+14h) is not set; the DLL entry stub (magic KXE2) now passes all reasons on, not only
  DLL_PROCESS_ATTACH. Seen with a debugger: glew32's first notice was reason 2. Both games start without a crash note now.
- Geometry Dash 2.204 reads two fields of its audio object it never set (GeometryDash.exe+12cf53: +18Ch, +19Ch of a 4DCh byte block) and hands them to
  FMOD before FMOD is started. Old heap contents there = crash in fmod.dll. bigheap_ext.c: blocks up to 64 KB (CLEAR_MAX) that a modern program gets
  from the process heap are cleared. Cost (probes/heapzero.c, HeapAlloc + HeapFree in a VM): 0.12-0.14 -> 0.15-0.16 us up to 1 KB, 3.2-3.7 -> 3.7-3.9 us
  for 4 to 64 KB. Heaps from HeapCreate, HeapReAlloc's new part and Windows 98 programs are as before. kextest [cleared memory].
  The game then starts from Steam by itself (3 of 3 starts, up to its Terms of Use notice).

## Build 220 - Half-Life (Steam's current build, 2024) starts and runs
- Its files are built for Windows 6.0 (hl.exe, hw.dll, sw.dll, ...); needs the Visual C++ 2015-2022 runtime, which Steam delivers but did not install here.
- SDL2.dll imports CM_Get_Device_IDA, CM_Get_Parent and CM_Locate_DevNodeA from SETUPAPI; Windows 98 has them in CFGMGR32 (sysdll_ext.c).
- libcef.dll (Chromium code) reads TLS slots inline: fs:[0E10h + 4*index] and TEB->TlsExpansionSlots at fs:[0F94h]. Its browser thread died at the first
  read; the game ran on with an "illegal operation" message behind it. veh_ext.c teb_slots_read answers both reads when they fault, nothing is
  rewritten. Slots of modern programs are KernelEx's (80 and up), so the second form is the one in use (probes/tebslots.c: 90 slots, two threads);
  the first form is written but no program here got a slot below 64 to try it with.
- Colours in hw.dll (OpenGL) are wrong in the test VM: Mesa 9x (vmwsgl32.dll, not ours) shows an ARGB4444 frame as RGB565. Decoded as 4444 the picture is
  right; no GDI call carries the frames. sw.dll (the game's software renderer) is right.

## Build 220 - .NET Framework 4.8's setup (NDP48-x86-x64-AllOS-ENU.exe) ends with exit code 3
- The stand-ins wevtapi.dll and (build 216) rstrtmgr.dll had only the names met so far. The setup (SetupEngine.dll) looks up 8 Evt and 7 Rm functions by
  name; without the DLL it does without, with the DLL and one name missing (EvtSetChannelConfigProperty, RmAddFilter) it throws an exception that
  nothing catches: abort, exit code 3, right after "Verifying Digital Signatures". Seen after 46 s with build 214 to 219; build 213 and older were only watched for
  70 to 100 s, and there the file reads were slower (pipe_ext.c disk_rw came with 214), so when it began is not known. stubs.txt now has them and the rest of both sets.
- Such a DLL stand-in must have every name a program may ask for: a missing one is worse than a missing DLL. kextest [names .NET 4.8's setup needs].
- Its folder is deleted at the end and KEXCRASH_setup.LOG with it; found with a test build that keeps all notes in WINDOWS\KEXLOGS.
- With 4.8 installed WPF stopped: DllNotFoundException for uxtheme.dll. It loads it with LOAD_LIBRARY_SEARCH_SYSTEM32; loader_ext.c searched SYSTEM only,
  KernelEx's own UXTHEME, PSAPI, USERENV and WTSAPI32 are in WINDOWS\KERNELEX. That folder now comes after SYSTEM, for "<Windows>\system32\name" too.

## Build 220 - Steam installs the runtimes of a game (installscript_log.txt: "Failed to start SteamService.exe ... GLE 2")
- Steam starts "\\?\C:\Program Files\Common Files\Steam\SteamService.exe" /installscript ...: Windows 98's CreateProcess does not know the long path
  prefix. procspawn_ext.c takes it off the program, the first word of the command line and the folder.
- The script's process is a .cmd file (start /w "" "%~dp0\VC_redist.x86.exe" /q ..., IF %ERRORLEVEL% == 3010 EXIT /B 0). Windows 98 has no interpreter for
  it. KEXCMD.EXE (tests/kexcmd.c, own work, a subset) runs it; CreateProcess and ShellExecuteExW hand .cmd files to it. .BAT files stay with
  COMMAND.COM. Anything it does not know ends the file with 9009 and a line in WINDOWS\KEXCMD.LOG. kextest [program names with a long path prefix].
- Result: the Visual C++ 2015-2022 runtime went in by Steam itself, Half-Life then started without help.

## Build 220 - IsWindow, the graphics surface of Chromium programs and Steam's freeze
- Steam's window did not come up in 3 of 16 restarts of steamwebhelper.exe with its "GPU accelerated rendering in web views" on. Browser thread: WM_WINDOWPOSCHANGING ->
  Compositor::DisableSwapUntilResize, a synchronous call to the GPU process, wait without end; its event was really not signalled. The GPU process was idle.
- In every start, also the good ones: "eglCreateWindowSurface failed with error EGL_BAD_NATIVE_WINDOW". ANGLE's Direct3D 9 renderer tests IsWindow(w) == TRUE; Windows 98
  answers with the address of its window record (probes/iswin.c). Chromium then changed to software drawing, just while the window appeared.
- gdiguard_ext.c kex_IsWindow: 1 or 0. The other "is ..." functions already answer 1. With it 100 of 101 restarts were good (the one: last point), and ANGLE really drew.
- But with Direct3D 9 (Mesa's driver in the test VM) Steam's main window stayed black in most places. So loader_ext.c angle_refused: libGLESv2.dll does not get D3D9.DLL.
  The GPU process then ends at its start and the program draws by software from the beginning: the same picture as in all builds before, without the change in between.
  KexNG\AngleD3D9 (DWORD) = 1 allows Direct3D 9; a D3D9Layer is always used. WebGL: none before, none now.
- Left: ending steamwebhelper.exe by force can leave Steam without a window (its connection to Steam stays dead: twice in about 190 forced
  restarts, once with "Failed mapping view for SteamChrome_MasterStream"); start Steam again. Not seen without force. With the final build 91 of 92 restarts good.

## Build 224 - pipes wake only who waits
- Every pipe change used to wake the helper thread of every process that had ever used a pipe (one global event), and each helper looked every 20 ms as well while a request was
  open. A browser with seven processes switched threads all the time for that, and Windows 98 reads the slow timer chip at every thread switch and timed wait (in a VM that alone was
  more than a quarter of the processor time). Now queue_op notes the waiting process in the arena (want[slot][side], arena version 6) and changed(slot) sets that process's own event;
  the helper's time limit (250 ms) is only for a peer that ended without a word. If two processes wait on the same end, the second one looks every 20 ms as before.
- Measured with a browser at rest on its start page: idle share 11 % -> about 20 %.

## Build 222 - Firefox 162.0.2 and Supermium 150-r4, installed by their own setups
- Firefox's setup offered "\Mozilla Firefox\" as its folder when an older Firefox was installed, and counted all files of drive C: for the size in Add/Remove Programs.
  Mozilla's GetLongPath (common.nsh) builds "C:\\Program Files": NT collapses doubled separators, Windows 98's GetFullPathName keeps them and FindFirstFile then takes
  "\\Program Files" for a server (error 53). link_ext.c kex_sep_a / kex_sep_w collapse them (leading "\\", "\\?\" and "\\.\" stay) in GetFullPathName, FindFirstFile(Ex),
  Get/SetFileAttributes(Ex), Create/RemoveDirectory and DeleteFile, for modern programs only. Probes nsispath.c, dblslash.c.
- SHGetSpecialFolderPath did not know CSIDL_LOCAL_APPDATA and the common folders; it now answers what SHGetFolderPath (SHFOLDER.DLL) answers (sysdll_ext.c).
- The browser stopped with an int3 before its first window: its sandbox hooks NtImpersonateAnonymousToken in every child and NTDLL's stand-in did not have it
  (service_resolver.cc NOTREACHED, found with Mozilla's public symbols). It exists now, shaped like a service stub, and answers STATUS_NOT_IMPLEMENTED.
- Supermium's setup: "Unsupported Windows version" (its 7-Zip package asks for an NT platform) - rules in kexsetup.c, Windows 10 21H2, also for the installed browser.
  Then "Error. Win32 error code is 0": SHFileOperation copies "folder\*" into a folder that does not exist yet; Windows 98 answers 0x75 (cancelled) in spite of
  FOF_NOCONFIRMMKDIR. sysdll_ext.c makes the folder first. Probe shfileop.c.
- Damage to Windows' shared memory at every Firefox start: "illegal operation" in Firefox, in its setup or in MPREXE, new threads without static TLS, Windows at a
  standstill, within some 8 starts. Firefox's WinErrorState (mozglue/misc/WindowsDiagnostics.h, since about 160) stores the last NT status itself, at TEB+0BF4h, three
  times on the main thread. Windows 98's thread block ends long before; the zero lands in the next record of KERNEL32's heap. In a memory snapshot the "next" link of
  a DLL record (MODREF) that had become 0 lay exactly at the thread block of Firefox's main thread + 0BF4h: the rest of the program's DLL list was lost, those records were
  never given back or freed while in use. Fix without a change to program code: peb_ext.c find_status_store sees the store when it visits the fs:[18h] loads, tebole_ext.c puts an
  execute breakpoint on it (DR1, DR2; DR3: next section) in every thread and goes on behind it; loader_ext.c waits until the threads are armed.
  Probe tebstat.c. How to look: IMTE+2Ah = number of users of a DLL, IMTE+2Ch = first MODREF (+8 next), process+4Ch = its MODREF list (+0 next).
- The crash log names empty static TLS slots and says whether Windows had announced the thread to kexnt. 51000 threads of tlsburst.c: none empty.

## Build 222 - Chromium's COM apartment check, wherever it is built in (Chrome 158 stopped after some 90 seconds)
- Chromium reads the thread's COM apartment from NT's TEB->ReservedForOle (+0F80h) without a call. Chrome 158 has the read in 39 places, Edge 159 in nine, Chrome 159 and
  Supermium 150 in one. Builds 192 to 221 put a breakpoint on the one function; Chrome 158.0.8127.37 ended at chrome.dll+c99d83c (BeginDownload), EAX=0.
- All 39 places of Chrome 158 and three of Edge are CHECKs: both "no" jumps go to an int3 of their own. kexnt sees that exception, asks COM (outside the handler), and only if the
  apartment is the one insisted on does the thread go on behind the check with the registers of the right answer; otherwise the program stops, as on NT (tebole_ext.c).
- Places that use the answer (Chrome 159, Supermium 150, six in Edge) have an execute breakpoint on the load, four at most together with Firefox's stores. A fifth and further
  place only gets the answer when the read of [r+0Ch] faults. No program code is changed.
- Where no memory lies behind the thread block at all, reads and stores of +0BF4h fault: the read gives 0, a store is left out (Firefox 162 reads the field first,
  xul.dll+ff7850, and ended at its start when the main thread's block was the last of its page; probe tebstat.c, 300 threads).
- Tried and dropped: a data breakpoint per thread on TEB+0F80h. Windows itself uses that memory. A freeze when a program ended (KERNEL32's own access after kexnt's detach),
  lost reports (about 1 in 20 000 under KVM, which loses them on Windows XP too) and a blue screen, "fatal exception 06 at 0008:00000093": interrupt 1 had reached the DOS side.
- The answer must not be worked out inside an exception handler: it starts and stops COM, and threads waiting for OLE32's locks there got stuck for good.
- Probes: olechk.c (52 cases, among them "wrong apartment, must stop"), olestorm.c (14 million checks under load, 0 wrong; the data breakpoint lost dozens in far fewer).

## Build 221 - Half-Life 2 and Among Us from Steam: two missing functions
- Half-Life 2 ended about one second after its start: "LIBXML2-2.DLL file is linked to missing export MSVCRT.DLL:_strtoi64" (needed by libfontconfig-1.dll too, both
  by vguimatsurface.dll). msvcrt_ext.c kex_c_strtoi64. Then menu, d1_trainstation_01/02, walking, saving and loading work on Direct3D 9 (Mesa's software driver).
- Among Us (Unity 2022.3, il2cpp): GameAssembly.dll imports DeleteVolumeMountPointW, error 31. chrome_ext.c: FALSE, ERROR_NOT_A_REPARSE_POINT (FAT has no
  mounted folders). The engine then stops at "d3d11: failed to create factory (887a0004)": the game has Direct3D 11 shaders only. Open: a Direct3D 11 layer.
- Steam's console command download_depot over an older download does not shorten files that got smaller (old bytes stay at the end); use an empty folder.
- Without internet Steam needs about 4 minutes after Windows' start until it goes to offline mode; games cannot be started before.
- kextest: _strtoi64, DeleteVolumeMountPointW. 1489 passed; one of two runs failed 1 check (connect time-out 29.9 s instead of 21 s on a busy host).

## Build 225 - two standstills of Windows 98, and what restricted programs may list
- VMM's memory lock is the mutex c00166c0 (98 SE; 5th DWORD = owner's TCB). Whoever holds it must never wait for VFAT, whose readers call _LinPageLock.
- Task Monitor: KEXALIAS IOCTL 1 -> _LinPageLock (lock held) -> page fault -> page-in read -> FIOLOG.VXD's hook writes APPLOG with an ordinary ring-0 write -> VFAT's shared lock,
  queued behind an exclusive waiter -> a reader inside VFAT -> wants the memory lock. shm_ext.c alias_view reads the pages in (IsBadReadPtr) before the IOCTL; kexsetup.c taskmon_apps()
  keeps TaskMon\ExcludeApps (REG_SZ, names of up to 8 characters without extension, separated by "\", read at taskmon's start). KexNG\TaskMonApps remembers which entries are ours.
- VMM's locked heap (heap 0, [c0016110]: NTKERN's thread objects, page tables, VFAT, VMM's own reserve block of 68 KB) grows page by page with _PageCommitContig, whoever asks. That service
  waits for both paging permits [c00171a0] with the memory lock held, while a page-in with a permit wants that lock. Freed blocks of up to 4800 bytes go to lists by size and are joined only
  after a growth, so the heap grows all the time (24 MB in 5.5 minutes of stress with three browsers). _PageCommit would still wait for one permit, _PageCommitPhys waits for none.
  KEXALIAS 9 hooks _PageCommitContig (Hook_Device_Service): a request for one page without address limits gets a page from a stock of locked pages (contig_try). The stock is filled by IOCTL 8 at
  the start of a modern program and with new threads, when a quarter of it is gone (shm_ext.c kex_thread_room, KexNG\ThreadRoom = KB, 0 = off). A page the heap gives back is found by its page
  table entry (stock_back). stock_works() tries one page before the hook is set. The driver stays loaded then. IOCTL 9 / probes/heapstock.c: counters.
  A breakpoint in VFAT (c004d44f) slows Windows 30 times: measure with breakpoints on the growth alone. Tried and dropped: letting the heap grow by 2 MB early; making VMM join the free blocks every 2 s.
- FindFirstFileA/W ask the token check like FindFirstFileExA/W: a thread with a lockdown token gets error 5.
- CreateIoCompletionPort: KernelEx's Default mode had "=std" (Windows 98's own, error 120). The setup takes the line out, uninstall puts it back; for a Windows 98 program
  kexgate_resolve answers with KERNEL32's own as before.
- Named pipes: CancelIoEx / CancelIo / CloseHandle end the queued requests themselves (pipe_ext.c cancel_ops), so the status stands in the OVERLAPPED when they return. The worker used to do
  it later. Firefox's crashhelper.exe does not wait for a request without an event and frees the OVERLAPPED: the late status went into a free heap block, and the next HeapFree - inside KXNP_LOCK -
  faulted. A thread with a machine-wide lock cannot be ended (kex_mc_enter), so the lock was lost and every modern program waited for it. Two more changes: requests are freed outside the lock, and
  ntproc_ext.c records what each thread holds (g_hold); the unhandled exception filter (crashlog_ext.c, now set at a modern program's first machine-wide lock) gives all of it back (kex_locks_abandon).
- Usage counts of 16-bit modules (ne_usage, NE header +2): each process adds 12 to 24 to GDI, USER, DDEML and COMM through the 32-bit system DLLs; TerminateProcess never gives them back. KRNL386
  counts to 4000h, the next one makes 8000h, then LoadLibrary16 fails: UNICOWS.DLL does not load, kexbasen's DllMain fails, no program starts. neusage_ext.c, at the start of a modern program: GDI at
  3000h or more -> 1000h off every module from 2800h on. GDI's database address is kept in KexNG\GdiModule and checked ("NE", name) before use. Found in a stress run of 43 rounds.
- A thread made while TerminateProcess ends its process is missed by Windows 98. With breakpoints set (tebole_ext.c) kexnt makes each thread suspended first; when its maker was ended before
  ResumeThread, the process stayed for ever. yield_ext.c kex_CreateThread: "must complete" from making the thread to letting it go (kex_mc_enter), and a new thread in a process marked as ending is
  ended at once. thrkill.c: 2 of 50 processes stayed before, 0 of 120 since.
- The same for a thread that is just going to sleep: it is marked (TDB+44h: 10000808h, others end as B0000808h) but not woken, and no call ends it. Setting its event did. threadterm_ext.c
  kex_term_unstick: only when all threads left are marked, and only events and semaphores with one handle and one waiting thread. Called after the end of another process (crashlog_ext.c, job_ext.c)
  and for leftovers at the start of a modern program (kexnt.c, 4 s later). Note in KEXCRASH: "a thread of it slept on: woken". unstick.c checks that a process in its own ExitProcess is left alone.
- Probes: sbxgap.c, pagelock.c, pipecanc.c, neusage.c, heapstock.c, thrkill.c, unstick.c.

## Build 225 - OneNote 2007: the start without IE 6, and a page that was not painted
- OneNote 2007 opens "Microsoft Strong Cryptographic Provider" while it opens its notebooks. Windows 98 has rsaenh.dll (the Enhanced provider, kexnt's stand-in since build 190) only
  with the 128-bit encryption of IE 5.5 / 6. With the Base provider alone the call failed with 80090019 and OneNote ended itself: write to address 0 at ONMain.DLL+2d0e15. Now
  the Base provider is the last choice (stubfix_ext.c). At its start OneNote only makes SHA-1 values with it.
- Such a handle is remembered (aes_ext.c, kind 2). RC2 / RC4 keys without a length are 128 bits long with the Strong provider and 40 with Base: the length is written out, so Base refuses.
  DES and 3DES in CryptDeriveKey get NTE_BAD_ALGID (RSABASE.DLL reads address 6613h there, ADVAPI32 makes that error 87). OneNote then says that it cannot create the encryption key:
  sections with a password need IE 6.
- GetRandomRgn: KernelEx's GetRandomRgn_NT added the DC's origin to every region. On NT (and in Wine) only the system region (4) is in screen coordinates; 1 to 3 are relative to the DC.
  gdiguard_ext.c random_rgn; kexsetup.c routes GDI32.GetRandomRgn in [NT40.names] to kexnt. Office's own GDI+ (OGL.DLL) reads the clip region with 3 when Windows calls itself NT:
  OneNote paints its text first, takes that area out of the clip region and fills the rest of the page, and the hole lay (window x, window y) too far to the right and down.
  This is also why OneNote 2010's page "is not cleared" with its OGL.DLL (Build 214). That file stays uninstalled; it was not tried again with this fix.
- Probes: rndrgn.c (regions), oglclr.c (fills through GDI+; run it under an NT rule), mapkill.c (what a program ended by force wrote into a mapped file is in the file).
- Not a KernelEx fault as far as measured: SharePoint Workspace 2010 ended by force in its first-start wizard ends itself at every start (exception e0000002, its error 80042000, right after
  it has read the half-made account back). All its file calls succeed. No Windows XP to compare with.

## 486 default build - KernelEx-NG runs on every CPU Windows 98 SE runs on (build 226, 2026-12-31)

Windows 98 SE runs on a 486DX. Up to build 225, released binaries were compiled for the Pentium Pro (-march=i686: CMOV,
FCOMI, long NOP 0F 1F) and kexnt used CPUID/RDTSC/CMPXCHG8B unchecked: on an emulated 486 (QEMU TCG `-cpu 486`, which
raises #UD for what the model lacks) the build-15x kexnt.dll crashed MPREXE at every boot ("invalid instruction in module
KEXNT.DLL", bytes 0F 43 C1 = cmovae). Now there is ONE build for all CPUs; work first done on build 153 (December), merged
with main after build 225. ONLY TESTED ON EMULATED CPUs (QEMU 486 and Pentium models), not on a real 486 or Pentium yet.

Build:
- CPUFLAGS := -march=i486 -mtune=i686 -mno-mmx -mno-sse for every target (-mtune=i686 = b152's instruction scheduling).
- third_party/mingw-crt486: the C runtime parts the toolchains ship as i686/SSE code, built with CPUFLAGS from the
  unchanged mingw-w64 v13 sources of llvm-mingw 20250114 (commit 9f56d8ee): start-up (crtexe/crtdll/gccmain/pseudo-reloc/
  TLS...), math (x87 versions of atan2 ceil cos exp floor fmax fmin fmod frexp pow erf sin sqrt sqrtf...), MinGW's printf
  (pformat, gdtoa, __mingw_vsprintf - G++ routes vsprintf there), wide-char helpers, strtoumax. Own small files:
  crt486_compat.h (force-included for C files: the v13 sources with older v12 headers, Debian's GCC), crt_atexit486.c
  (_crt_atexit only v13's libmsvcrt.a has; msvcrt's _onexit underneath), emutls486.c (GCC's __emutls_get_address -
  Debian's libgcc.a has CMOV in it; only the kextls.dll test DLL uses __thread). CRT486_EXE / CRT486_DLL (-nostartfiles +
  crtexe.o/crtdll.o) before the objects and CRT486_END (libcrt486.a crtend.o) at the END of each link line: GNU ld takes
  archive members only for objects named before the archive (with the library in front, Debian's i686 libmingwex was
  linked silently). Releases are built with Debian's GCC (b222's binaries say GCC); llvm-mingw works the same way.
- check_cpu486.py: make iso disassembles EVERY MZ file of the assembled CD tree (PE and LE/VxD, 213 files) and fails on
  CMOV, FCMOV, F(U)COMI(P), long NOP, CPUID, RDTSC(P), RDMSR/WRMSR, RDPMC, CMPXCHG8B, SYSENTER/EXIT, MMX/SSE registers,
  EMMS, FXSAVE/FXRSTOR, PREFETCH, *FENCE, CLFLUSH, MOVNTI outside functions named *cpu486_guarded* and kexnt's
  _libm_sse2_* (called only by SSE2 programs). Skipped by name because they need SSE2 by nature: WIN10/* (the builder's
  own Windows 10 DLLs), TESTS/ucrtbase.dll, TESTS/ucrttest.exe. An MZ file that is neither PE nor LE fails the check.
  KEXALIAS.VXD and KXSBX.VXD (Open Watcom -5s, prebuilt) pass it as they are.
- The stub-mark check of make iso also accepts a .buildid section header in the first 4 KB, as KEXSETUP's
  looks_like_our_stub does: a from-scratch build (main too) has no kexnt_crt.c symbol and failed every stub that imports
  nothing from kexnt.
- Imports of every file on the GCC-built CD compared with the released b222 image: new are only __p___initenv and
  __p___mb_cur_max (msvcrt) and GetModuleHandleA/GetProcessHeap/HeapAlloc/HeapFree (kernel32) - all exported by Windows
  98 SE's own DLLs. (An earlier llvm-only build of cpu486 had wtsapi32.dll importing MSVCRT _initterm_e, which Windows
  98 lacks: Chromium's delay-load of WTSAPI32 then hit NOTREACHED; crt486 has its own _initterm_e since.)

Run time (cpu_ext.c, kexnt_common.h): CPUID only after the EFLAGS ID bit test; RDTSC only with CPUID.TSC (else the
QueryPerformanceCounter count); CMPXCHG8B only with CPUID.CX8 (else a process-wide lock for 64-bit data and a "jmp $"
sequence for 8-byte code patches, fwdload_pic.c has its own position-independent copy). Hot paths keep the i686 code of
build 152: timeGetTime, GetTickCount64, InterlockedCompareExchange64 and the SList functions are compiled twice
(KEX_P6_CLONE: target("arch=i686") clone with the inline instructions, chosen once at DLL attach when CPUID has
CMOV+CX8+TSC, else the i486 clone; dispatcher = load, compare, jump). Programs/tools use tests/cpu486.h for CPUID.
KEXSETUP: Windows 10 DLLs only on a CPU with SSE2 (they use SSE2 and CMOV throughout; Windows 10 itself needs SSE2); on an
older CPU the stubs are installed, and a Windows 10 DLL that an earlier KEXSETUP put there ("w10:" in KEXNG.LST) is
replaced by the stub (base98dma's DWrite.dll crashed kextest on the emulated 486); a file KernelEx-NG did not put there is
never touched, only reported. kextest skips its NPOT texture check on OpenGL 1.x (Windows 98's GDI Generic, what a
486/Pentium VM gets when the SoftGPU Mesa driver cannot run).
Not ours (need newer CPUs by nature): Windows 10 DLLs, Chromium-based browsers (SSE3) and Firefox (SSE2), SoftGPU's
VMHAL9X.DLL (Tray3d: pxor xmm1 on the emulated 486), KernelEx 4.5.2 itself (not rebuilt).

Tests (private harness vmharness/agent486 = TCG, agent486k = KVM; disks in vm486/):
- QEMU TCG -cpu pentium, fresh base98dma, CD installed on that CPU: kextest 1488 passed, 0 failed.
- QEMU TCG -cpu 486, same: 1486/2 - both kextest.c:8300/8303 "every slot taken" (xwnd): a helper process gets 1.5 s to
  fill 64 slots; under emulation it is not done in time. The released b222 under TCG -cpu max fails the same two checks.
- KVM, clean35b + ZENFIX9X, b222 vs this build on fresh overlays: kextest 1482/3 on both, twice each (the 3 known clean35b
  GDI+ metafile checks); kextest takes 170-181 s on both.
- KVM speed, same two disks booted alternately (3 boots x 3 runs each, kextest "only memory_status"): timeGetTime through
  kexnt 24.15-24.66 M calls in 2.5 s (mean 24.41 M) vs b222 23.53-24.01 M (mean 23.71 M) - every sample of this build
  above every b222 sample; 1000 x SwitchToThread 621-632 ms on both.
- Browsers on the same disks (KVM, clean35b network layout host=10.0.2.5/dns=10.0.2.6), seconds until example.com shows:
  Chrome 159 4-20 s on both after the first start; Edge 159 9-23 s on both; Firefox 162 7-27 s (this build) / 4-25 s
  (b222); Mozilla's Firefox setup 63/69 s (this build) vs 69/72 s (b222) on fresh disks. On BOTH builds some of Chrome's
  first starts after its installation stayed at "Loading..." for more than 5 minutes; the Chromium work could not repeat it on
  the b222 disk later (page after 15-20 s), cause open.
- Repeated on build 225 + this work (GCC, 213 files OK; the ret sizes of all 1063 stub exports equal b225's): emulated 486 and
  emulated Pentium, fresh disks, 512 MB: kextest 1494/2 each, only the two "every slot taken" timing checks (which passed on the
  Pentium in the earlier run). KEXALIAS 9's stock of pages (probes/heapstock.c): state 1, none asked in vain, on both.
  With 64 MB both start Windows, run kextest "only memory_status" (5/0) and hold the 256 KB stock (1 chunk, state 1) once a
  modern program has started (state 0 before that). The full kextest was not run with 64 MB.
  KVM, clean35b + ZENFIX9X, fresh overlays: kextest 1490/3 twice on this build and twice on b225 (the same 3 checks).
  timeGetTime through kexnt, alternating boots: 23.46-23.81 M calls in 2.5 s vs b225 22.51-23.06 M. Browsers on the Chromium
  session's disk (fin2), 3 rounds after a warm-up, seconds until example.com shows, this build / b225: Chrome 159 15-16 / 14-18,
  Edge 159 20 / 19-21, Firefox 162 19-20 / 20-21, Supermium 150 18-19 / 20-21; no process left behind in those rounds.
- .NET (KVM, disk with .NET 3.5/4.0): the 3.5, 4.0 and 4.8 suites 55/55 each on this build and on b225; .NET 4.8 setup exit 0 after
  243 s vs 245 s.
- Browser stress (KVM, clean35b + ZENFIX9X + Chrome 159 + Edge 159; Chromium, Edge and Chrome opened and closed overlapping for 2700 s,
  automatic updates off by policy), this build / b225: 30 / 31 rounds, 88 of 90 / 93 of 93 pages shown in time, 0 / 0 processes left at
  the end, every browser still starts.
- The released CD (build 226): kextest 1494/2 on the emulated 486 (the two timing checks), 1496/0 on the emulated Pentium, 1490/3 twice
  under KVM on clean35b (the 3 known metafile checks).
- OPEN (seen once, on this build, updates on; the code concerned is the same in b225): Chrome's update left the crash helper of its
  setup.exe behind. The helper's parent had ended, hang_ext.c orphan_watch called TerminateProcess(self), exit code 0 and "ending" set in
  the process database (PDB+20h 10800200h), but its last thread was not marked (TDB+44h = 8), so kex_term_unstick leaves it alone; it
  waits in KERNEL32 in rounds of 60 s. Chrome's mini installer then tries to delete that setup.exe without a pause (100 % CPU) until
  Windows restarts. 256 setup runs (16 at a time) and about 150 Chrome processes whose browser process was ended did not bring it
  back, on neither build.

## KernelEx settings of programs on a CD belong to that disc (build 227, 2027-01-01)

Fault: a user's VMware Tools setup.exe on a CD was told it runs on Windows XP SP3 and refused; AppSettings\Configs had a value for
exactly E:\SETUP.EXE. KernelEx saves by full path, so a mode chosen for one disc applied to the same path on every later disc.
Reproduced with two ISOs (probes/cdset: setup.c, cdset.c, props.c, cdwatch.c): XP SP3 set for disc A, disc B's setup.exe saw 5.1 too.

KERNELEX.DLL (4.5.2, not rebuilt by us) reads the rules into memory at the Windows start and looks them up by path before any code of
ours runs. So the rule itself has to be right before the program starts:
- HKLM\Software\KernelEx\KexNG\Discs, value "<PATH>|<volume serial>|<label>" = "<flags hex> <configuration>" remembers a setting with
  its disc. KernelEx's own rule for the path exists only while that disc is in the drive. cdrule.h cdr_sync makes that so through
  kexSetModuleSettings / kexResetModuleSettings, which also change KERNELEX.DLL's memory: valid for the next program start.
- Callers: the tab (sheet.cpp, when it opens and on OK) and KEXDISC.EXE (kexdisc.c), a native program without C runtime, which runs only
  while a setting exists. The tab starts it and writes RunServices "KexNGDisc"; it removes that entry and ends with the last setting.
- Measured (Windows 98 SE, ATAPI CD): WM_DEVICECHANGE "removed" at once, "arrived" 4-6 s later, the volume readable before that;
  GetVolumeInformation 0-26 ms, 10 ms and error 21 with an empty drive, no box (SEM_FAILCRITICALERRORS). With AutoInsertNotification=0
  there is no message at all. So: after a message one look a second for 15 s; while a setting is on, a look every 2 s; while none is
  on, no access (the notification is switched off for burning CDs).
- While a program with that path runs, its rule stays: gate_ext.c looks up the ancestors' rules by path for their child processes.
- CD-ROM drives only (GetDriveType, no disc access), exact paths only. No polling of floppies (their motor would run).
- kexsetup.c disc_rules: a setting from before has no disc. It is moved to "<PATH>|old", not applied, and listed; /u puts it back, and
  removes the Discs key, the RunServices entry and KEXDISC.EXE. A setting that is on at that moment stays as KernelEx's own rule.
Limit: a program started in the first seconds after its disc was put in may still run in default mode.
Tests: two discs through the real tab and through cdset.c; swap, empty drive, program still running, restart with the other disc in,
notification off, both discs with settings, back to default, a hard-disk rule (untouched), install over an old rule, /u. Fresh
clean35b (KVM): kextest 1490/3 twice, as build 226. Not tested on a real CD drive.

## Read-only data of large DLLs shared between processes; threads TerminateProcess missed (build 227, 2027-01-01)

1. Commit charge of browsers (veh_ext.c share_const). Reported: Steam and Chrome together reach the 4 GB commit limit.
   - How Windows 98 SE maps a DLL into a further process (KERNEL32 4.10.2222, 0xBFF85888): per section of the header copy all processes share (module table
     entry +4), pages are attached from a process that has them (_PageAttach), unless the section is writable or carries flag 0x10. The loader sets 0x10
     on the section an import address lies in (0xBFF885CB), and 0x80000800 when an imported DLL is not where it was for the last process.
     Such a section is mapped from the file again, all of it. Linkers put the import table into .rdata.
   - Measured in memory images, frame by frame: .text and .reloc of chrome.dll shared; .rdata (Chrome 159 27 MB, Edge 159 37 MB) a copy per process, the
     same bytes. Edge's lies behind the 256 MB file offset, is filled by kex_bigsec_entry and so was really in RAM: 123 MB of duplicates.
   - share_const, at the DLL entry of the first process: a new header copy from KERNEL32's own shared heap (Windows frees it with the module) with the section cut
     in two. The import part goes to the END of the table: Windows keeps section numbers with the pages it has mapped. The old copy (under 1 KB) stays
     allocated, another process may be loading with it. Conditions: DLL for NT 5+, at its preferred address, never relocated (entry +20h = 0), 1 MB or
     more in front of the import pages, read-only in the file. big_const_readonly: the shared part of a big image is made read-only.
   - Clearing 0x80000800 alone shares NOTHING, although VirtualQuery then reports the pages read-only. Compare physical frames, not protections.
   - "committed in modules" in KEXPROF is address space, not charge: it counts shared pages in every process.
   - probes/roshare.c: a second process is charged 4096 KB less for a DLL with 4 MB of constants; changes to constants and to the import table stay with
     the process that makes them. KexNG\ShareConst = 0: off. Steam's libcef.dll has 20.9 MB of this kind; not measured.
   - Not changed: CreateThread with STACK_SIZE_PARAM_IS_A_RESERVATION is charged the whole size at once on Windows 98 (probe: 16 x 1 MB = 16.6 MB).
2. The open point of the 486 section above (a process that stays after TerminateProcess). Reproduced: probes/thrkill.c mode s, threads made by
   SHLWAPI's SHCreateThread, which calls Windows' CreateThread past kexnt's lock: 1 process in 60 to 90 stays, with threads that have no mark (TDB+44h = 8).
   threadterm_ext.c end_missed ends them from outside. Only when the process was ended by force: its database then has 10800000h without 00200000h;
   in a process inside its own ExitProcess both are set (measured in a DLL's DLL_PROCESS_DETACH: 10a00220h). Done after a kexnt TerminateProcess of
   another process, and 4 s after the start of any modern program for what is left over. Same leftover, old DLL: still there after two modern programs;
   new DLL: gone after the first, twice. hang_ext.c orphan_watch ends its process through kex_TerminateProcess now.

## Build 227 - Outlook 2007's crash when it closes: an icon destroyed twice
- "OUTLOOK caused a general protection fault in module USER.EXE at 001e:1dd7", in about half of all closings, on every build since at least 222. The memory of the crashed PC: Outlook
  sends WM_COPYDATA to the taskbar (Shell_NotifyIcon, NIM_DELETE). USER.EXE makes a 16-bit block for such a message (1:1c64) and copies it back at 1:1dc1; the block was free by then.
- Cause: Outlook calls DestroyIcon a second time for icons it has destroyed (OUTLOOK.EXE 3011a134, MSO 32740ea6; at every closing). NT answers FALSE. A Windows 98 icon handle is a 16-bit
  memory block: the second call frees whatever has the number by now and answers TRUE.
- gdiguard_ext.c icon_gone / is_icon_now: DestroyIcon and DestroyCursor of modern programs remember what they destroyed (one bit per selector). Such a handle is passed on again only
  when its block is an icon (CURSORICONINFO header, read through GetThreadSelectorEntry); else FALSE, ERROR_INVALID_CURSOR_HANDLE and a KEXCRASH note. Limit: when the number
  belongs to another icon by now, that icon is destroyed as before.
- Lesson: DestroyIcon and KERNEL32's MapSL (ordinal 357) change EBX/ESI/EDI on Windows 98. Never call them past guard_call.
- Probes: iconstale.c (crashes Windows 98 without the fix), traydel.c (tray icons in many sizes, always worked), copytmo.c (WM_COPYDATA answered late, receiver ended: always worked).

## Build 227 - two rare faults of browsers found in the long test rounds

1. "Loading...", no page (Supermium, 2 of 3 full rounds, each time at its fourth start; the 486 session saw the same picture with Chrome). Memory image: in the network
   service one thread holds the loader lock (P_IPHLPA.DLL's DllMain loads IPHLPAPI.DLL, which starts Winsock) and waits for WS2_32's lock at 7600E420; another is in the
   process's first WSAStartup, holds that one and waits for the loader lock (GetModuleFileName, 7600A263). ws_ext.c startup(): a program's WSAStartup takes the
   loader lock first (veh_ext.c kex_loader_lock, KERNEL32 ordinals 97/98 on the process database + 60h), so the order is the same in both. Routed by name and by
   number 115 (WS2_32, WSOCK32). probes/wsrace.c: 10 of 18 to 26 processes waited for ever before, 0 of 400 now. Independent of the changes above.
2. Chrome 159 ended itself after 83 s (once): the COM apartment CHECK in BeginDownload, now `call function / cmp eax,2 / jnz int3`. The execute breakpoint in the function
   gives the answer; its report was lost, and the second chance at the int3 (build 222) knew only checks with the load built in. tebole_ext.c fn_site finds the
   caller at the int3: exactly one jump may lead there, and it must be that compare. probes/olefn.c: 4 failed before, 0 now.
Tools: vmtmp/ffhang1/tdb.py missed every thread whose VMM control block lies above D0000000h (since build 225 VMM's heap grows there); it does not any more.
Open: in one round (of four) a Chromium stayed after closing and an Edge after 10 minutes of stress, no memory image; 0 in 208 rounds of stress since. Point 1 may
have been the cause, not proven.

## Pipe names with "\\?\pipe\", CallNamedPipe, WerGetFlags (build 227, 2027-01-01)

Measured on Windows 98 SE with build 226 (probes/pipename.c, werflags.c):
- CreateNamedPipe and WaitNamedPipe refused "\\?\pipe\x" (error 123), CreateFile gave 3; "\\.\pipe\x" worked. libuv (Node, Electron)
  uses the first form. pipe_ext.c pipe_name_a takes both now; every function with a pipe name goes through it, so both are one pipe
  (also for the instance limit and FILE_FLAG_FIRST_PIPE_INSTANCE).
- CallNamedPipeA/W never reached our pipes, with either form (error 53: Windows 98 looked for a server in the network). Now in
  pipe_ext.c: open, wait while the pipe is in use, one message each way. "\\server\pipe\x" still goes to Windows 98.
- KERNEL32!WerGetFlags was missing, so newer 32-bit Go programs did not load. WerSetFlags keeps the flags now, WerGetFlags gives them back
  (0 for other processes).
Tests: fresh overlay of the DMA base (KVM, ZENFIX9X): pipename 136/0 (build 226: 38 failed), werflags 0 failed.
Wine 10 passes the same pipe checks. WerGetFlags has no reference (Wine: not implemented).

### 32-bit Go programs: NT's thread and system data, without changing the program or Windows

Vencord's VencordInstallerCli.exe (Go 1.27) prints its -help and exits with 0, on a console and with the output in a file. What was in the way,
in this order:
1. fs:[34h] (teb34_ext.c). Go's runtime (asmstdcall) writes 0 there before every API call and reads the error from there: TEB.LastErrorValue on NT.
   On Windows 98 it is the head of the thread's list of free descriptor cells, used when KERNEL32 passes memory to 16-bit code (C0000005 at
   KERNEL32+1ed6; probes/teb34.c shows it without Go). Considered and rejected by the user's rule (no rewriting of programs, no change of
   Windows 98): rewriting three instructions; swapping two fields in KERNEL32. Instead the place is handed over at each call: import entries and
   GetProcAddress results of such a program are small entries of ours. In: Windows' value back, the program's becomes the last error; out: the
   other way round. The function returns through a "jmp reg" byte pair that the program's code contains anyway, so its caller is still the program
   (KernelEx resolves by caller).
   - Who gets it: Windows 98, exe linked by Go (linker 3.0) or GNU ld (2.x, with Go's imports), with "mov dword fs:[34h], imm" in its code. Nothing is
     looked through or changed for any other program.
   - Callbacks: the program's 0 hits Windows' list. It is rebuilt from the cells seen in it. The test for "this cell is still the list's" has to be
     strict: a first version took cells that KERNEL32 had released and that were other descriptors by then; afterwards Windows' KERNEL32 process
     crashed (KERNEL32+19061, list of unloaded modules) and consoles stayed open. After a callback Windows finds the program's value: even ones
     below 64K fault in one of five known places (kex_teb34_fix repeats them with the right list), odd ones mean "empty". Values of 10000h and up
     get their lowest bit set inside callbacks, because an even one might be readable memory.
   - Cost, KVM: a call of GetCurrentThreadId about 70 ns in all; no cost for other programs.
   - Not covered: functions a program gets by other ways than its imports and GetProcAddress; DLLs written in Go; Windows 95 and ME.
2. 7FFE0000h, NT's shared page (usershared_ext.c): Go reads the time there. Made at the first read, then kept current by a thread every 10 ms.
   Programs that never read it have neither.
3. -1 as "this process": KEX_SELF (kexnt_common.h) in DuplicateHandle, TerminateProcess, GetProcessTimes, OpenProcessToken, Read/WriteProcessMemory,
   VirtualQueryEx and everything that uses kex_process_id. Windows 98's own value is 7FFFFFFFh.
4. VirtualQuery(Ex) with a buffer above 28 bytes: Windows 98 answers 0 without an error, NT 28 (probes/vqsize.c).
5. NTDLL!RtlGetNtVersionNumbers for programs in KernelEx's default mode.
Go's own thread-local storage is no problem: below slot 64 it would write to fs:[0E10h+], but kexnt's TlsAlloc gives 80 and up, and Go uses fs:[14h]
then (probes/tlsgo.c).
Tests: probes/teb34cb.c (15000 callbacks up to 4 deep, EnumWindows, 320 threads that end by returning) 0 failed on Windows 98 and Wine 10; ten rounds of it
with a Vencord start after each: 10 of 10, nothing left. probes/usershd.c 0 failed. Fresh disk (KVM, DMA base, ZENFIX9X): kextest 1511/0 (build 226: 1506/0, five checks are new).
Not tried: other Go programs, installing with Vencord's program, .NET, Office, long browser runs.

### The console modes of Windows 10 (convt_ext.c, build 227)

Modern console programs (terminal libraries of Go, Rust and others) ask SetConsoleMode for 200h (keys as escape sequences) and 4h/8h (escape
sequences in the output). Windows 98 answers 87; Vencord's menu ended with "error making raw: The parameter is incorrect", its colour codes showed
as text. convt_ext.c keeps the newer bits beside Windows' own and does the work with Windows 98's console functions. Programs that never set them
go the old way.
- Output: WriteConsoleA/W and WriteFile go through a parser: cursor, erase, insert/delete, scroll margins, 16/256/24-bit colours (the nearest of
  16; two colours that become one are kept readable), title, other screen (?1049), cursor on/off, line drawing set, cursor report. Everything else is
  swallowed. Signs the code page lacks: a similar one, the DOS glyph in a control code's place (arrows, bullets), or "?".
- Input: ReadConsole/ReadFile with 200h and without line input. ReadConsoleInput gives plain key events (NT: sequences there too).
- GetConsoleProcessList: this process and, up to the console (WINOA386.MOD), the ones that started it; 1 = started with a double click.
- Measured on Windows 98 (KVM): WriteConsole costs 0.4 ms and more, writing the cells directly 0.01; a question about the console right after the
  cursor was moved takes 10 ms. So cells are written directly, the cursor is set once per call, and a write within 30 ms of the last one does
  not ask where the cursor is (the program's own SetConsoleCursorPosition/SetConsoleTextAttribute end that). 25 ms a line became 4 to 5.
- An MS-DOS Prompt has 25 lines and tells of 24. COMMAND.COM's prompt can stand on the 25th, where only WriteConsole reaches: it is scrolled up once.
- The modes belong to the process, on NT to the console: a child process starts without them.
Tests: probes/convt.c (reads the screen back; build 226: no such mode), Vencord's menu in a window and full screen: arrows, text field, Ctrl+C, Quit, help.
OPEN, Go programs and the network: names are looked up, connections fail with error 120. kex_CreateIoCompletionPort takes sockets only in .NET programs
and after a program asked for ConnectEx (sock_ext.c clr()); Go attaches the socket first. Switching it on is not enough: Go also needs "no packet
after immediate success" (kex_sock_ov_post does not look at skip) and a CancelIoEx that ends a pending WSARecv.

## Build 227 - all browsers stuck at once, a helper that stays, Basilisk's endless loop

1. USER32's window mutex lost (threadterm_ext.c kex_user_mutex, kex_end_others_marked). Memory image of a night of stress: Edge, Chrome and Chromium all closing for ever, new ones stuck
   at their start. USER32 takes the machine-wide mutex "User32WindowHandleMutex" while it changes its per-window counts (BFC0780E, from DestroyWindow and from the clean-up of a
   thread's windows). An Edge helper called TerminateProcess(self) while one of its threads had it. That thread, marked for its end, first needs the process's loader
   lock; the lock's owner was being ended too and Windows was destroying ITS left-over window, which needs the mutex.
   - A marked thread does not end at once. One that waits for the mutex is still handed it, leaves KERNEL32's no-kill section and dies with it. So giving the mutex back right after marking
     the threads loses it in the first round. kexnt takes the mutex at a moment when nobody waits (object +4, readable from ring 3), marks the threads at the highest priority, and
     gives it back when nobody waits any more (60 ms at most). TerminateProcess(self): mark all others that way first. TerminateProcess(other), TerminateThread,
     ExitProcess's own ending of threads and end_missed: under the mutex. KexNG\UserMutexGuard = 0: off.
   - probes/winkill.c: lost after 1 to 90 rounds (build 226: after 8), now 0 in 1300 rounds, ended by itself and from outside. A program for Windows 98 that ends a process
     is not guarded. Three more mutexes of this kind exist (User32HandleMutex, User32DeviceInterfaceMutex, User32UniqueGuidMutex); never seen involved.
2. A Chromium renderer stayed with all 16 threads suspended, its own watch too. Most likely Crashpad's handler had suspended it for a report and was ended by kexnt's watch
   (hang_ext.c orphan_watch, its browser was gone) before it resumed it. ntproc_ext.c susp_note writes down what a helper (--type=) has suspended, in a section
   KXSUSP_<process> that the target keeps open; the watch resumes it first, or the next modern program does. Any other program may leave a process suspended, as on
   NT. probes/susphelp.c: 2 of 3 cases failed before, 0 now. The link to Crashpad is inferred, not seen.
3. sndw_ext.c: 23 wide-character functions of WINMM. Windows 98 has them as empty shells (push 120 / SetLastError / mov eax,8 / ret); kexnt passed the calls on to those. Report:
   Basilisk unusable, 100 % load, would not close. Its WebRTC mixer code ignores that mixerGetDevCapsW fails, takes the number of lines from a structure nobody filled in and
   calls mixerGetLineInfoW without end (38.9 million times in the profile; in a 47-minute session almost from the start). probes/sndw.c: 71 of 75 failed, 0 now. A page that
   lists the sound devices: never answered and the browser stayed after closing; now answered, closed after 1 s. Left out: mciSendCommandW, mmioInstallIOProcW, mciDriver*.
   The profiler did not show the thread: prof_ext.c keeps 160 threads, the session had 322.
4. Basilisk 2026.11.01 against the same build on one core of the same CPU under Wine (work units): loops 87 %, typed arrays 91 %, text 78 %, JSON 93 %, DOM 100 %, new objects 40 %,
   canvas 33 %, fresh memory 24 % (4.3 us a page). Memory and drawing are where time can still be won.

## Pipes: a connect is finished by the client's CreateFile (2027-01-02)

Firefox 162's main process crashed in 3 of 12 starts right after a restart of Windows: xul.dll+1ba158b, a runnable whose vtable and reference count (its
first 8 bytes) were 0. At every start of a child process Firefox's crash helper code makes a pipe, calls ConnectNamedPipe with a 20-byte heap OVERLAPPED
without an event, opens the client end itself and asks GetOverlappedResultEx once with 0 ms. On NT the connect is finished when the client's CreateFile
returns. Here only the worker thread finished it: the answer was ERROR_IO_INCOMPLETE, Firefox freed the OVERLAPPED without a cancel, and the worker
later wrote Internal = 0 and InternalHigh = 0 into the block, which could belong to another object by then. Old fault (build 226 has it too); the
channel between the child and the crash helper never came up either.

Now (pipe_ext.c, step_own): open_client finishes this process's own pending connect on that pipe before it returns, and GetOverlappedResult(Ex) without a
wait tries the request once itself before it says "not yet" (the client may be in another process). Lock order as everywhere: arena, then g_ops_cs.

probes/pipeconn.c: before 999 of 1000 blocks overwritten (client in the same thread), 16 of 200 (client in another process); now 0.

Found by reading, same round: end_missed checks the owner of a thread again after it has waited for USER32's mutex (the thread number could belong to
another process by then); mciSendStringW fills buffers of 65536 characters and more.

## A program's exit no longer ends kexnt's own threads while they have another thread stopped (2027-01-02)

Firefox's setup.exe stayed after "Finish", twice in some 25 installations. Memory image: its main thread was in kexnt's kex_exit_end_others, waiting for the
sampler (prof_ext.c), with a suspend count of 1; the sampler was gone. The sampler, the hang dump (hang_ext.c), the thread snapshot (crashlog_ext.c) and the
breakpoints (hwbp_ext.c, tebole_ext.c) stop a thread for a moment: SuspendThread, Get/SetThreadContext, ResumeThread. TerminateThread of such a thread can
end it between the two (probes/termsusp.c, Windows' own calls: once in 4210 tries), and the thread that is ending the program stays stopped for ever.

Now kex_susp_in / kex_susp_out (threadterm_ext.c): one lock for the whole process, held around each stop and while the exit ends the other threads
(kex_exit_end_others, kex_end_others_marked). The sampler only runs with KexNG\Profile = 1 (PROFON.REG, off by default); the other three run rarely.
probes/exitsusp.c ends 1600 programs with the sampler on.

## KEXALIAS 10: the page stock no longer damages VMM's list of swappable pages (2027-01-02)

Builds 225 and 226 (KEXALIAS 9) keep pages ready for VMM's driver heap. Such a page had lock count 1 (_PageCommit, _LinPageLock) and was mapped into the heap with
_PageCommitPhys (page table entry with bit 800h). Windows' own heap pages come from _PageCommitContig, which marks the frame as locked for ever (count F188h);
VMM's lock and unlock both skip such a frame. NTKERN's MmProbeAndLockPages locks by linear address (_LinPageLock, 04000000h): for an 800h entry VMM counts only the
page table. MmUnlockPages unlocks by frame number (_LinPageUnLock, 04000000h): that does count the frame. So a WDM driver (sound through KMIXER, USB, direct I/O)
that locked a buffer in the driver heap took the count to 0, the frame went into the list of swappable pages while the heap still used it, and each further
unlock counted down the links there. Two blue screens in VMM's walk of that list were seen with these builds: VMM(01)+59FA (a virtual machine, 2026-12-31) and +59F8
(a real PC, 2027-01-02). Found by reading; proven with probes/pglock.c + pglock_vxd.c (throwaway Windows): with version 9 the frame is in the list after the first
lock and unlock, with version 10 the count stays F188h as on Windows' own page. Not proven: that this was the cause of those two blue screens.

Version 10: chunk_new takes its pages from the original _PageCommitContig, one by one, in the fill (no lock held; 1143 pages take about 0.1 s). contig_try also
locks the heap page once by its linear address, which keeps the page table resident as VMM's own way does. kexnt asks for version 10 or later; with an older
driver there is no stock. Still open: the same mismatch for aliases (IOCTL 1) whose address a program hands to direct I/O; older and much rarer.

Same round, threadterm_ext.c: the look for leftover processes (kex_term_leftovers) leaves programs for Windows 98 alone, and a program in its own ExitProcess gets 20 s
instead of 4 (a DLL may wait in its detach); OpenThread is looked up before any lock.

## API set DLLs look their functions up at load (2027-01-02)

Firefox's setup stood still once in the full test rounds: firefox.exe --backgroundtask (started by default-browser-agent.exe) had its main thread in the C runtime's
setlocale, which holds the runtime's locale lock, calling a function of api-ms-win-core-localization-l1-2-0.dll for the first time. kt_resolve in that DLL called
GetProcAddress, and Windows 98's wants the loader lock. A thread that was just ending held it (DLL_THREAD_DETACH of ucrtbase.dll) and wanted the locale lock. On NT
such a call takes no lock. Now kt_preload (gen_apiset_thunks.py, called by api_sets_shim.c at the attach) resolves every entry whose DLL is loaded already, which is
KERNEL32's always; only the others still wait for the first call. probes/apilock.c: stands still with the old DLL, comes back with the new one.

2027-01-02, spin locks of ended threads, second part (ntproc_ext.c `holder_dead`, iocp_ext.c): in the second hour of a stress run all browsers stood
still. Memory image: a Chrome tab process that had called TerminateProcess had one thread left, kexnt's pipe worker. It held KXNP_LOCK and waited in
kex_spin_slow for iocp_ext.c's lock, whose owner had been ended with the flags B0000008h (+44h of the thread database). The old test wanted
10000800h. KERNEL32 sets 80000000h when it starts to take a thread apart, after the thread's own code has run for the last time: 26 of 26 ended
threads in the image had it, 0 of 218 living ones. Both tests count now; a lock in a process's own memory is also free when the thread database
belongs to another process by now. A process that is being ended queues no completions any more. probes/spindead.c: the old DLL loses the lock at the
first try, the new one took it over 141 times in 260 tries, longest wait 0.5 s.
