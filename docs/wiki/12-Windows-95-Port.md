# Windows 95 port

KernelEx 4.5.2 on Windows 95 lives in its own repository, [KernelEx-95](https://github.com/VC-Sandbox/KernelEx-95):
KernelEx 4.5.2 working on Windows 95 OSR 2 as it does on Windows 98/ME, giving Windows 95 the functions Windows 98
added, with one setup for 95, 98 and ME. KernelEx-NG (`kexnt.dll`) on Windows 95 comes next, on branch `win95-port`.

The technical record - every difference between the 95 and 98 kernels that KernelEx depends on, how each was
proven, and what is still missing - is
[WIN95.md](https://github.com/VC-Sandbox/KernelEx-95/blob/main/WIN95.md) in that repository. In short:

1. **Build.** KernelEx 4.5.2 was rebuilt from source with clang/lld and Open Watcom, and checked against the stock
   release on Windows 98 (same kextest results, DLLs at the same addresses), for every CPU Windows 9x runs on
   (486 code, checked instruction by instruction, tested on emulated 486 and Pentium).
2. **VxD.** VKrnlEx patches the loader inside KERNEL32. Windows 95's KERNEL32 has different code there, so the
   patch patterns have 95 variants. Windows 95 also runs VxDs with FS = 0, so the VxD's ring-0 exception frames
   are skipped there (found with a debug build that writes to QEMU's port 0E9h console).
3. **Core.** Some process (PDB) and module (MODREF) fields sit at other offsets on 95, kernel object types are
   numbered differently, and three internal KERNEL32 functions core calls are found by 95 patterns. Every offset
   was read from 95's own code and then checked on the running system with a probe program.
4. **API libraries.** kexbases/kexbasen call functions that only exist on 98; on 95 they are bound at run time
   with 95 fallbacks (`common/k95imp.c`). On 95, kexbases also exports the 98-only functions to programs: Windows
   98's own "not implemented" stubs are reproduced exactly, the rest are implemented for 95 where possible.
5. **Windows 98 API level.** On Windows 95 only, KernelEx adds what Windows 98 SE has and 95 lacks: the 98
   functions of KERNEL32, USER32, ADVAPI32, SHELL32 4.72, COMCTL32, IMM32, RASAPI32 and NTDLL, all of SHLWAPI 5.0
   (Internet Explorer 5's version), and the DLLs 95 does not have at all (SHFOLDER, IPHLPAPI, SENSAPI, POWRPROF,
   HID, OLEACC, CFGMGR32, SETUPAPI, CABINET - `aux95/`): real device-tree and INF functions, cabinet
   extraction and creation, and Active Accessibility objects that work between processes. Test programs in `verify/` run on stock 98 and on 95
   and their results are compared line by line; where 98 itself fails or behaves oddly, 95 does the same.
   Microsoft's own updates for 95 (Internet Explorer 5.x, DirectX, Windows Installer, the runtimes) are installed
   from Microsoft's packages; KernelEx ships none of them.

SSE on Windows 95: the optional SSE95.VXD (`sse95/`) turns SSE on and gives every thread its own XMM
registers, as Windows 98 SE does - tested against 98 SE with multi-threaded register checks, compiler-generated
SSE2 code, DOS boxes running at the same time, and a deliberately broken build that the tests catch.

What cannot work on 95: fibers - Windows 95 keeps a per-thread selector list at `fs:[10h]`, exactly where programs
expect the current fiber, and its smaller TIB has no free slot to move it to; exact write watching (it would need a
page-fault hook); hardware features without drivers (HID devices, ACPI power states).
