# KernelEx 4.5.2 source (Windows 95 port base)

This folder is the unmodified KernelEx 4.5.2 source by Xeno86 (GPL v2), taken from the project's
SourceForge release `KernelEx-4.5.2-source-2.tar.bz2`
(sha256 `ab7d16f7d025cf298edcb0b284898ba8034a478d244088a015231e18b68a23b7`), without `util/msvc6chk.zip`.

It is the base for the Windows 95 port on the `win95-port` branch: first it is made to build with clang
(the original build used Visual C++ 6.0 and the Windows 98 DDK), then Windows 95 support is added.
The top-level `core/`, `apilibs/`, `vxd/` ... folders of this repository hold the later 4.6.0 Beta 1 source
and are not used for this port.
