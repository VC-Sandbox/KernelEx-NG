/*
 *  KernelEx - Open Watcom port of the VxD (GPL v2)
 *
 *  Stand-in for the Windows 98 DDK's <basedef.h> and the parts of <vmm.h>/<vwin32.h> that VKrnlEx uses,
 *  with the DDK's (upper-case) names mapped onto the MIT-licensed vmm.h in this folder. Values are the
 *  documented VMM ones. The DDK's own headers are not used.
 */
#ifndef __KEX_WATCOM_BASEDEF_H
#define __KEX_WATCOM_BASEDEF_H

#ifndef _WINDOWS_
#include <windows.h>
#endif
#include "vmm.h"

typedef DWORD HVM;

#define VXD_SUCCESS             TRUE
#define VXD_FAILURE             FALSE

/* DDK spelling of the system control messages */
#define SYS_CRITICAL_INIT       Sys_Critical_Init
#define DEVICE_INIT             Device_Init
#define BEGIN_PM_APP            Begin_PM_App
#define SYS_DYNAMIC_DEVICE_INIT Sys_Dynamic_Device_Init
#define SYS_DYNAMIC_DEVICE_EXIT Sys_Dynamic_Device_Exit

#define UNDEFINED_INIT_ORDER    Undefined_Init_Order

/* DDK name of the device descriptor block (vmm.h calls it tagVxD_Desc_Block / DDB) */
#define VxD_Desc_Block          tagVxD_Desc_Block

/* pages */
#define PAGESHIFT               12
#define PAGEMASK                0xFFF
#define PAGE(addr)              ((DWORD)(addr) >> PAGESHIFT)
#define NPAGES(size)            (((DWORD)(size) + PAGEMASK) >> PAGESHIFT)

/* VWIN32 DeviceIoControl parameter block (Win32 SDK layout) */
typedef struct kex_DIOCParams { /* SDK field names; vmm.h has the same layout as struct DIOCParams */
	DWORD Internal1;
	DWORD VMHandle;
	DWORD Internal2;
	DWORD dwIoControlCode;
	DWORD lpvInBuffer;
	DWORD cbInBuffer;
	DWORD lpvOutBuffer;
	DWORD cbOutBuffer;
	DWORD lpcbBytesReturned;
	DWORD lpoOverlapped;
	DWORD hDevice;
	DWORD tagProcess;
} DIOCPARAMETERS;
typedef DIOCPARAMETERS *PDIOCPARAMETERS;

/* code/data placement pragmas of the DDK: with wlink everything goes to locked segments */
#define VxD_ICODE_SEG
#define VxD_IDATA_SEG

#endif
