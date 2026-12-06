/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  DLLs Windows 98 SE has and Windows 95 lacks, for Windows 95 only (aux95/<dll>/). Each is installed in the
 *  KernelEx folder and listed under HKLM\Software\KernelEx\KnownDLLs95: KernelEx core loads it for a program that
 *  imports the DLL, as long as the system has no DLL of that name. Exports follow Windows 98's (names, ordinals);
 *  tools/k95dll.py generates the export file and failing stubs for everything not implemented here.
 *  X95 marks an implemented function (named x95_<export>), X95DATA implemented data.
 */
#ifndef __AUX95_H
#define __AUX95_H

#include <windows.h>

#define X95
#define X95DATA

#endif
