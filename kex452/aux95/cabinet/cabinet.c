/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  CABINET.DLL for Windows 95 (the cabinet file API: FDI to extract, FCI to make cabinets; Windows 98 SE has it,
 *  Windows 95 only gets it with later Internet Explorer versions). fdi.c, fci.c, mszip.c and lzx.c do the work;
 *  here are the exports. FDI/FCI are cdecl as the cabinet SDK declares them. Version: what Windows 98 SE's
 *  CABINET.DLL (5.00.2147.1) reports, measured with verify/k98cab.c.
 */
#include "../aux95.h"
#include "k95fdi.h"

X95 HFDI __cdecl x95_FDICreate(PFNALLOC pfnalloc, PFNFREE pfnfree, PFNOPEN pfnopen, PFNREAD pfnread, PFNWRITE pfnwrite,
		PFNCLOSE pfnclose, PFNSEEK pfnseek, int cpuType, k95_ERF* perf)
{
	return k95_FDICreate(pfnalloc, pfnfree, pfnopen, pfnread, pfnwrite, pfnclose, pfnseek, cpuType, perf);
}

X95 BOOL __cdecl x95_FDIIsCabinet(HFDI hfdi, INT_PTR hf, k95_FDICABINETINFO* pfdici)
{
	return k95_FDIIsCabinet(hfdi, hf, pfdici);
}

X95 BOOL __cdecl x95_FDICopy(HFDI hfdi, char* pszCabinet, char* pszCabPath, int flags, PFNFDINOTIFY pfnfdin,
		PFNFDIDECRYPT pfnfdid, void* pvUser)
{
	return k95_FDICopy(hfdi, pszCabinet, pszCabPath, flags, pfnfdin, pfnfdid, pvUser);
}

X95 BOOL __cdecl x95_FDIDestroy(HFDI hfdi)
{
	return k95_FDIDestroy(hfdi);
}

X95 BOOL __cdecl x95_FDITruncateCabinet(HFDI hfdi, char* pszCabinetName, USHORT iFolderToDelete)
{
	return k95_FDITruncateCabinet(hfdi, pszCabinetName, iFolderToDelete);
}

X95 HFCI __cdecl x95_FCICreate(k95_ERF* perf, PFNFCIFILEPLACED pfnfcifp, PFNALLOC pfna, PFNFREE pfnf,
		PFNFCIOPEN pfnopen, PFNFCIREAD pfnread, PFNFCIREAD pfnwrite, PFNFCICLOSE pfnclose, PFNFCISEEK pfnseek,
		PFNFCIDELETE pfndelete, PFNFCIGETTEMPFILE pfnfcigtf, k95_CCAB* pccab, void* pv)
{
	return k95_FCICreate(perf, pfnfcifp, pfna, pfnf, pfnopen, pfnread, pfnwrite, pfnclose, pfnseek, pfndelete,
			pfnfcigtf, pccab, pv);
}

X95 BOOL __cdecl x95_FCIAddFile(HFCI hfci, char* pszSourceFile, char* pszFileName, BOOL fExecute,
		PFNFCIGETNEXTCABINET pfnfcignc, PFNFCISTATUS pfnfcis, PFNFCIGETOPENINFO pfnfcigoi, USHORT typeCompress)
{
	return k95_FCIAddFile(hfci, pszSourceFile, pszFileName, fExecute, pfnfcignc, pfnfcis, pfnfcigoi, typeCompress);
}

X95 BOOL __cdecl x95_FCIFlushCabinet(HFCI hfci, BOOL fGetNextCab, PFNFCIGETNEXTCABINET pfnfcignc, PFNFCISTATUS pfnfcis)
{
	return k95_FCIFlushCabinet(hfci, fGetNextCab, pfnfcignc, pfnfcis);
}

X95 BOOL __cdecl x95_FCIFlushFolder(HFCI hfci, PFNFCIGETNEXTCABINET pfnfcignc, PFNFCISTATUS pfnfcis)
{
	return k95_FCIFlushFolder(hfci, pfnfcignc, pfnfcis);
}

X95 BOOL __cdecl x95_FCIDestroy(HFCI hfci)
{
	return k95_FCIDestroy(hfci);
}

/* Windows 98 SE's: the version string, and DllGetVersion writes the version as two DWORDs (5.0, 2134.1) at
   offsets 12 and 16 of a 20-byte structure and nothing for other sizes */
X95 char* WINAPI x95_GetDllVersion(void)
{
	static char v[] = "5.00.2134.1";
	return v;
}

X95 HRESULT WINAPI x95_DllGetVersion(DWORD* p)
{
	if (p && !IsBadWritePtr(p, 20) && p[0] == 20)
	{
		p[3] = 0x00050000;
		p[4] = 0x08560001;
	}
	return S_OK;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r)
{
	if (reason == DLL_PROCESS_ATTACH)
		DisableThreadLibraryCalls(h);
	return TRUE;
}
