/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  The FDI/FCI interface of CABINET.DLL (as the cabinet SDK documents it: callbacks and structures are cdecl,
 *  "DIAMONDAPI"), written so that it also builds on the build machine for aux95/cabinet/cabtest.c.
 */
#ifndef __K95FDI_H
#define __K95FDI_H

#include "k95cab.h"

#ifdef _WIN32
#include <windows.h>
#define K95CDECL __cdecl
#else
#include <stdint.h>
typedef intptr_t INT_PTR;
typedef int BOOL;
typedef unsigned short USHORT;
typedef unsigned int UINT;
typedef unsigned long ULONG;
#define K95CDECL
#endif

typedef struct { int erfOper; int erfType; BOOL fError; } k95_ERF;

enum
{
	FDIERROR_NONE, FDIERROR_CABINET_NOT_FOUND, FDIERROR_NOT_A_CABINET, FDIERROR_UNKNOWN_CABINET_VERSION,
	FDIERROR_CORRUPT_CABINET, FDIERROR_ALLOC_FAIL, FDIERROR_BAD_COMPR_TYPE, FDIERROR_MDI_FAIL, FDIERROR_TARGET_FILE,
	FDIERROR_RESERVE_MISMATCH, FDIERROR_WRONG_CABINET, FDIERROR_USER_ABORT
};
enum
{
	fdintCABINET_INFO, fdintPARTIAL_FILE, fdintCOPY_FILE, fdintCLOSE_FILE_INFO, fdintNEXT_CABINET, fdintENUMERATE
};

typedef struct
{
	long cbCabinet;
	USHORT cFolders, cFiles, setID, iCabinet;
	BOOL fReserve, hasprev, hasnext;
} k95_FDICABINETINFO;

typedef struct
{
	long cb;
	char *psz1, *psz2, *psz3;
	void* pv;
	INT_PTR hf;
	USHORT date, time, attribs, setID, iCabinet, iFolder;
	int fdie;
} k95_FDINOTIFICATION;

typedef void* (K95CDECL *PFNALLOC)(ULONG cb);
typedef void (K95CDECL *PFNFREE)(void* pv);
typedef INT_PTR (K95CDECL *PFNOPEN)(char* pszFile, int oflag, int pmode);
typedef UINT (K95CDECL *PFNREAD)(INT_PTR hf, void* pv, UINT cb);
typedef UINT (K95CDECL *PFNWRITE)(INT_PTR hf, void* pv, UINT cb);
typedef int (K95CDECL *PFNCLOSE)(INT_PTR hf);
typedef long (K95CDECL *PFNSEEK)(INT_PTR hf, long dist, int seektype);
typedef INT_PTR (K95CDECL *PFNFDINOTIFY)(int fdint, k95_FDINOTIFICATION* pfdin);
typedef int (K95CDECL *PFNFDIDECRYPT)(void* pfdid);
typedef void* HFDI;

HFDI k95_FDICreate(PFNALLOC pfnalloc, PFNFREE pfnfree, PFNOPEN pfnopen, PFNREAD pfnread, PFNWRITE pfnwrite,
		PFNCLOSE pfnclose, PFNSEEK pfnseek, int cpuType, k95_ERF* perf);
int k95_FDIIsCabinet(HFDI hfdi, INT_PTR hf, k95_FDICABINETINFO* pfdici);
int k95_FDICopy(HFDI hfdi, char* pszCabinet, char* pszCabPath, int flags, PFNFDINOTIFY pfnfdin, PFNFDIDECRYPT pfnfdid,
		void* pvUser);
int k95_FDIDestroy(HFDI hfdi);
int k95_FDITruncateCabinet(HFDI hfdi, char* pszCabinetName, USHORT iFolderToDelete);

/* FCI */
enum
{
	FCIERR_NONE, FCIERR_OPEN_SRC, FCIERR_READ_SRC, FCIERR_ALLOC_FAIL, FCIERR_TEMP_FILE, FCIERR_BAD_COMPR_TYPE,
	FCIERR_CAB_FILE, FCIERR_USER_ABORT, FCIERR_MCI_FAIL
};
enum { statusFile, statusFolder, statusCabinet };

typedef struct
{
	ULONG cb, cbFolderThresh;
	UINT cbReserveCFHeader, cbReserveCFFolder, cbReserveCFData;
	int iCab, iDisk, fFailOnIncompressible;
	USHORT setID;
	char szDisk[256], szCab[256], szCabPath[256];
} k95_CCAB;

typedef int (K95CDECL *PFNFCIFILEPLACED)(k95_CCAB* pccab, char* pszFile, long cbFile, BOOL fContinuation, void* pv);
typedef INT_PTR (K95CDECL *PFNFCIOPEN)(char* pszFile, int oflag, int pmode, int* err, void* pv);
typedef UINT (K95CDECL *PFNFCIREAD)(INT_PTR hf, void* memory, UINT cb, int* err, void* pv);
typedef int (K95CDECL *PFNFCICLOSE)(INT_PTR hf, int* err, void* pv);
typedef long (K95CDECL *PFNFCISEEK)(INT_PTR hf, long dist, int seektype, int* err, void* pv);
typedef int (K95CDECL *PFNFCIDELETE)(char* pszFile, int* err, void* pv);
typedef BOOL (K95CDECL *PFNFCIGETTEMPFILE)(char* pszTempName, int cbTempName, void* pv);
typedef BOOL (K95CDECL *PFNFCIGETNEXTCABINET)(k95_CCAB* pccab, ULONG cbPrevCab, void* pv);
typedef long (K95CDECL *PFNFCISTATUS)(UINT typeStatus, ULONG cb1, ULONG cb2, void* pv);
typedef INT_PTR (K95CDECL *PFNFCIGETOPENINFO)(char* pszName, USHORT* pdate, USHORT* ptime, USHORT* pattribs, int* err,
		void* pv);
typedef void* HFCI;

HFCI k95_FCICreate(k95_ERF* perf, PFNFCIFILEPLACED pfnfcifp, PFNALLOC pfna, PFNFREE pfnf, PFNFCIOPEN pfnopen,
		PFNFCIREAD pfnread, PFNFCIREAD pfnwrite, PFNFCICLOSE pfnclose, PFNFCISEEK pfnseek, PFNFCIDELETE pfndelete,
		PFNFCIGETTEMPFILE pfnfcigtf, k95_CCAB* pccab, void* pv);
BOOL k95_FCIAddFile(HFCI hfci, char* pszSourceFile, char* pszFileName, BOOL fExecute, PFNFCIGETNEXTCABINET pfnfcignc,
		PFNFCISTATUS pfnfcis, PFNFCIGETOPENINFO pfnfcigoi, USHORT typeCompress);
BOOL k95_FCIFlushCabinet(HFCI hfci, BOOL fGetNextCab, PFNFCIGETNEXTCABINET pfnfcignc, PFNFCISTATUS pfnfcis);
BOOL k95_FCIFlushFolder(HFCI hfci, PFNFCIGETNEXTCABINET pfnfcignc, PFNFCISTATUS pfnfcis);
BOOL k95_FCIDestroy(HFCI hfci);

/* the CFDATA checksum (cabinet format description) */
u32 k95_cab_checksum(const u8* p, unsigned n, u32 seed);

#endif
