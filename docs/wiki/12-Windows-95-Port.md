# Windows 95 port

Branch `win95-port`, in progress. Goal: KernelEx 4.5.2 working on Windows 95 as it does on Windows 98/ME, giving
Windows 95 the functions Windows 98 added; then KernelEx-NG (`kexnt.dll`) on Windows 95.

The technical record - every difference between the 95 and 98 kernels that KernelEx depends on, how each was
proven, and what is still missing - is [kex452/WIN95.md](../../kex452/WIN95.md). In short:

1. **Build.** KernelEx 4.5.2 was rebuilt from source with clang/lld and Open Watcom, and checked against the stock
   release on Windows 98 (same kextest results, DLLs at the same addresses).
2. **VxD.** VKrnlEx patches the loader inside KERNEL32. Windows 95's KERNEL32 has different code there, so the
   patch patterns have 95 variants. Windows 95 also runs VxDs with FS = 0, so the VxD's ring-0 exception frames
   are skipped there (found with a debug build that writes to QEMU's port 0E9h console).
3. **Core.** Some process (PDB) and module (MODREF) fields sit at other offsets on 95, kernel object types are
   numbered differently, and three internal KERNEL32 functions core calls are found by 95 patterns. Every offset
   was read from 95's own code and then checked on the running system with a probe program.
4. **API libraries.** kexbases/kexbasen call functions that only exist on 98; on 95 they are bound at run time
   with 95 fallbacks (`common/k95imp.c`). On 95, kexbases also exports the 98-only functions to programs: Windows
   98's own "not implemented" stubs are reproduced exactly, the rest are implemented for 95 where possible.

What cannot work on 95: fibers - Windows 95 keeps a per-thread selector list at `fs:[10h]`, exactly where programs
expect the current fiber.
