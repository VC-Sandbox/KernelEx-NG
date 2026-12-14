# ZEN2FIX

A one-time patch of the local `KERNEL32.DLL` for Windows 95 and Windows 98 guests running in a virtual machine on an
AMD Zen 2 (family 17h) host. It works like patcher9x: it changes your own copy of the file once, keeps the original as
a backup, and adds nothing that loads at boot, so it costs no memory at run time. No Microsoft file is shipped.

## The problem

On Zen 2 hosts (KVM, also nested), Windows 9x guests crash at random: fault dialogs at impossible addresses, jumps to
address 0, blue screens, hangs. Captures show the stack pointer moved by amounts no instruction could produce, always
around KERNEL32's 16-bit/32-bit thunk stack switches (`QT_Thunk`, `FT_Thunk`). The crashes vanish when the host's CPU
stack engine is turned off. Inside the guest, a VM exit (`cpuid`) placed right at every one of these stack switches
also removes them; serialising instructions without an exit, delays and return-stack refills do not.

Test results (Windows 98 SE, crash reproducer, 60 runs per arm unless noted):

| image | clean runs |
|---|---|
| unpatched | 20/60 |
| cpuid at all thunk switches | 59/60 (and 8/8 in an earlier round) |

## What the patch does

Each thunk stack switch is found by its byte pattern and moved into free space at the end of a code section of
`KERNEL32.DLL`, with a `cpuid` next to it:

* 32→16 bit (`mov ss,dx ; mov esp,esi ; sub ebp,ebx`): `cpuid` (registers saved without touching the stack), then the
  switch, then a jump back.
* 16→32 bit (`mov ss,di ; lea esp,[ecx+ebx]`): the switch, then `cpuid`, then a jump back.

Windows 98 SE has 5 + 5 such switches, Windows 95 OSR2.5 has 4 + 4. Nothing else in the file changes except the size
field of the section that receives the new code and an 8-byte marker. Each switch costs one extra VM exit (a few
microseconds) inside a VM; on real hardware the patch is not meant to be used.

## Use

Copy `ZEN2FIX.EXE` into the guest and run it from an MS-DOS prompt:

```
ZEN2FIX            check the CPU, write the patched copy, replace KERNEL32.DLL at the next restart
ZEN2FIX /STATUS    show whether KERNEL32.DLL is patched and what the CPU check says
ZEN2FIX /UNDO      put the original back at the next restart
ZEN2FIX /FORCE     patch without the AMD Zen 2 / virtual machine check
ZEN2FIX /FILE in out   patch a copy of a KERNEL32.DLL (nothing is replaced)
```

The patched copy is `SYSTEM\KERNEL32.Z2N`, the backup `SYSTEM\KERNEL32.Z2B`; `WININIT.INI` swaps the file before Windows
starts. Restart Windows after running it.

The CPU check refuses to patch unless the CPU reports AMD family 17h and a hypervisor. `/FORCE` skips that check but
never patches a CPU without the `cpuid` instruction (386, early 486), which would crash on the patched code. Windows ME
is refused for now: it is untested, and its System File Protection restores `KERNEL32.DLL`.

## Building

`build.sh` builds `ZEN2FIX.EXE` with i686-w64-mingw32-gcc (i586, no SSE/MMX, imports only KERNEL32, PE subsystem 4.0)
and `z2hosttest`, a build-machine tool that runs the same patch code on a file.
