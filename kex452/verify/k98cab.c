/*
 *  k98cab - CABINET.DLL test (GPL v2): FDI on cabinets of the Windows 98 SE CD (LZX cabinet set PRECOPY1/2,
 *  MSZIP WIN98_OL, CHL99 with reserved fields; put them next to the EXE), with every notification logged and a
 *  CRC-32 of each file extracted, error cases, and FCI (two linked cabinets made from generated files, extracted
 *  again). Windows 98 SE's own DLL, or on Windows 95 KernelEx's aux95 one: the lines must match, except the FCI
 *  cabinet sizes (another compressor). Output k98cab.log in the EXE's folder. Build (no SSE, Windows 4.0):
 *    i686-w64-mingw32-gcc -O1 -march=i586 -mno-sse -Wl,--subsystem,console:4.0 -o k98cab.exe k98cab.c -lcabinet
 */
#include <windows.h>
#include <fdi.h>
#include <fci.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>

static FILE* g;
static char dir[MAX_PATH], outdir[MAX_PATH], next_cab[256];
static int skip_odd, abort_at, ncopy;
#define P(...) do { fprintf(g, __VA_ARGS__); fprintf(g, "\n"); fflush(g); } while (0)

static unsigned crc_tab[256];
static unsigned crc_file(const char* path, long* size)
{
	unsigned c = 0xffffffff;
	unsigned char b[4096];
	int n, i;
	FILE* f = fopen(path, "rb");
	*size = 0;
	if (!f)
		return 0;
	while ((n = (int) fread(b, 1, sizeof(b), f)) > 0)
	{
		for (i = 0 ; i < n ; i++)
			c = crc_tab[(c ^ b[i]) & 0xff] ^ (c >> 8);
		*size += n;
	}
	fclose(f);
	return ~c;
}

static FNALLOC(m_alloc) { return malloc(cb); }
static FNFREE(m_free) { free(pv); }
static FNOPEN(f_open) { return _open(pszFile, oflag, pmode); }
static FNREAD(f_read) { return _read((int) hf, pv, cb); }
static FNWRITE(f_write) { return _write((int) hf, pv, cb); }
static FNCLOSE(f_close) { return _close((int) hf); }
static FNSEEK(f_seek) { return _lseek((int) hf, dist, seektype); }

static const char* nm(const char* s) { return s ? s : "(null)"; }

static FNFDINOTIFY(note)
{
	char path[MAX_PATH];
	switch (fdint)
	{
	case fdintCABINET_INFO:
		P("  CABINET_INFO next '%s' disk '%s' set %u #%u", nm(pfdin->psz1), nm(pfdin->psz2), pfdin->setID, pfdin->iCabinet);
		if (!next_cab[0])
			strcpy(next_cab, pfdin->psz1 && pfdin->psz1[0] ? pfdin->psz1 : "-");
		return 0;
	case fdintPARTIAL_FILE:
		P("  PARTIAL_FILE %s prev '%s' '%s'", nm(pfdin->psz1), nm(pfdin->psz2), nm(pfdin->psz3));
		return 0;
	case fdintCOPY_FILE:
		ncopy++;
		P("  COPY_FILE %s cb %ld date %04x time %04x attr %04x folder %u", nm(pfdin->psz1), pfdin->cb, pfdin->date,
				pfdin->time, pfdin->attribs, pfdin->iFolder);
		if (abort_at && ncopy == abort_at)
			return -1;
		if (skip_odd && (ncopy & 1))
			return 0;
		sprintf(path, "%s%s", outdir, pfdin->psz1);
		return _open(path, _O_BINARY | _O_CREAT | _O_TRUNC | _O_WRONLY, _S_IREAD | _S_IWRITE);
	case fdintCLOSE_FILE_INFO:
	{
		long size;
		unsigned crc;
		_close((int) pfdin->hf);
		sprintf(path, "%s%s", outdir, pfdin->psz1);
		crc = crc_file(path, &size);
		P("  CLOSE_FILE_INFO %s size %ld crc %08x date %04x time %04x attr %04x cb %ld", nm(pfdin->psz1), size, crc,
				pfdin->date, pfdin->time, pfdin->attribs, pfdin->cb);
		DeleteFileA(path);
		return TRUE;
	}
	case fdintNEXT_CABINET:
		P("  NEXT_CABINET '%s' disk '%s' fdie %d", nm(pfdin->psz1), nm(pfdin->psz2), pfdin->fdie);
		return pfdin->fdie ? -1 : 0;
	case fdintENUMERATE:
		/* (the other fields are left from earlier notifications) */
		P("  ENUMERATE cb %ld set %u #%u folder %u", pfdin->cb, pfdin->setID, pfdin->iCabinet, pfdin->iFolder);
		return 0;
	}
	P("  notification %d", fdint);
	return 0;
}

static void copy_set(HFDI h, ERF* erf, const char* first)
{
	char name[256];
	strcpy(name, first);
	for (;;)
	{
		BOOL r;
		next_cab[0] = 0;
		r = FDICopy(h, name, dir, 0, note, NULL, NULL);
		P(" FDICopy %s = %d erf %d %d %d", name, r, erf->erfOper, erf->erfType, erf->fError);
		if (!r || !strcmp(next_cab, "-") || !next_cab[0])
			break;
		strcpy(name, next_cab);
	}
}

static void t_fdi(void)
{
	ERF erf;
	HFDI h;
	FDICABINETINFO ci;
	static const char* cabs[] = { "PRECOPY1.CAB", "PRECOPY2.CAB", "WIN98_OL.CAB", "CHL99.CAB", "K98CAB.EXE", NULL };
	int i;
	memset(&erf, 0x55, sizeof(erf));
	h = FDICreate(m_alloc, m_free, f_open, f_read, f_write, f_close, f_seek, cpuUNKNOWN, &erf);
	P("FDICreate %s erf %d %d %d", h ? "ok" : "NULL", erf.erfOper, erf.erfType, erf.fError);
	for (i = 0 ; cabs[i] ; i++)
	{
		char path[MAX_PATH];
		int fh;
		BOOL r;
		sprintf(path, "%s%s", dir, cabs[i]);
		fh = _open(path, _O_BINARY | _O_RDONLY);
		memset(&ci, 0x55, sizeof(ci));
		memset(&erf, 0x55, sizeof(erf));
		r = FDIIsCabinet(h, fh, &ci);
		P("FDIIsCabinet %s = %d: cb %ld folders %u files %u set %u #%u reserve %d prev %d next %d erf %d %d %d", cabs[i],
				r, ci.cbCabinet, ci.cFolders, ci.cFiles, ci.setID, ci.iCabinet, ci.fReserve, ci.hasprev, ci.hasnext,
				erf.erfOper, erf.erfType, erf.fError);
		P(" position after %ld", _lseek(fh, 0, SEEK_CUR));
		_close(fh);
	}
	P("WIN98_66 to WIN98_67 (three files continued):");
	copy_set(h, &erf, "WIN98_66.CAB");
	P("set from PRECOPY1:");
	copy_set(h, &erf, "PRECOPY1.CAB");
	FDIDestroy(h);
	h = FDICreate(m_alloc, m_free, f_open, f_read, f_write, f_close, f_seek, cpuUNKNOWN, &erf);
	P("PRECOPY2 on its own:");
	copy_set(h, &erf, "PRECOPY2.CAB");
	P("WIN98_OL:");
	copy_set(h, &erf, "WIN98_OL.CAB");
	P("CHL99, every other file skipped:");
	skip_odd = 1;
	copy_set(h, &erf, "CHL99.CAB");
	skip_odd = 0;
	P("CHL99, aborted at the third file:");
	ncopy = 0;
	abort_at = 3;
	copy_set(h, &erf, "CHL99.CAB");
	abort_at = 0;
	P("missing cabinet:");
	memset(&erf, 0x55, sizeof(erf));
	copy_set(h, &erf, "NOSUCH.CAB");
	P("not a cabinet:");
	memset(&erf, 0x55, sizeof(erf));
	copy_set(h, &erf, "K98CAB.EXE");
	P("FDIDestroy %d", FDIDestroy(h));
}

/******************************** FCI ********************************/

static FNFCIFILEPLACED(fci_placed)
{
	P("  placed %s %ld cont %d in %s #%d disk %d", pszFile, cbFile, fContinuation, pccab->szCab, pccab->iCab, pccab->iDisk);
	return 0;
}
static FNFCIALLOC(fci_alloc) { return malloc(cb); }
static FNFCIFREE(fci_free) { free(memory); }
static FNFCIOPEN(fci_open) { int h = _open(pszFile, oflag, pmode); if (h == -1) *err = errno; return h; }
static FNFCIREAD(fci_read) { return _read((int) hf, memory, cb); }
static FNFCIWRITE(fci_write) { return _write((int) hf, memory, cb); }
static FNFCICLOSE(fci_close) { return _close((int) hf); }
static FNFCISEEK(fci_seek) { return _lseek((int) hf, dist, seektype); }
static FNFCIDELETE(fci_delete) { return DeleteFileA(pszFile) ? 0 : -1; }
static int ntemp;
static FNFCIGETTEMPFILE(fci_temp)
{
	char path[MAX_PATH];
	sprintf(path, "%sFCITMP%d.TMP", dir, ntemp++);
	DeleteFileA(path);
	if ((int) strlen(path) >= cbTempName)
		return FALSE;
	strcpy(pszTempName, path);
	return TRUE;
}
static int nstatus[3];
static char stlog[4096];
static FNFCISTATUS(fci_status)
{
	if (typeStatus < 3)
		nstatus[typeStatus]++;
	if (strlen(stlog) < sizeof(stlog) - 64)
	{
		if (typeStatus == statusCabinet)
			sprintf(stlog + strlen(stlog), " C(%s)", cb1 == cb2 ? "=" : cb1 < cb2 ? "<" : ">");
		else
			sprintf(stlog + strlen(stlog), " %c", typeStatus == statusFile ? 'f' : typeStatus == statusFolder ? 'F' : '?');
	}
	if (typeStatus == statusCabinet)
		return cb2;
	return 0;
}
static void stflush(const char* what)
{
	P("  status during %s:%s", what, stlog);
	stlog[0] = 0;
}
static const char* fci_prefix = "FCI";
static FNFCIGETNEXTCABINET(fci_next)
{
	P("  next cabinet asked: #%d disk %d '%s' prev size>0 %d", pccab->iCab, pccab->iDisk, pccab->szCab, cbPrevCab > 0);
	sprintf(pccab->szCab, "%s%d.CAB", fci_prefix, pccab->iCab);
	sprintf(pccab->szDisk, "DISK%d", pccab->iCab);
	return TRUE;
}
static FNFCIGETOPENINFO(fci_openinfo)
{
	BY_HANDLE_FILE_INFORMATION bhfi;
	FILETIME ft;
	HANDLE h = CreateFileA(pszName, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
	if (h == INVALID_HANDLE_VALUE)
	{
		*err = ENOENT;
		return -1;
	}
	GetFileInformationByHandle(h, &bhfi);
	CloseHandle(h);
	*pdate = 0x2d86;    /* a fixed date: the log compares across machines */
	*ptime = 0x6000;
	*pattribs = (USHORT) (bhfi.dwFileAttributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
			FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE));
	(void) ft;
	return _open(pszName, _O_RDONLY | _O_BINARY);
}

static void make_file(const char* name, int size, int kind)
{
	char path[MAX_PATH];
	FILE* f;
	int i;
	unsigned x = 12345;
	sprintf(path, "%s%s", dir, name);
	f = fopen(path, "wb");
	for (i = 0 ; i < size ; i++)
	{
		x = x * 1103515245 + 12345;
		fputc(kind == 0 ? 'a' + i % 26 : kind == 1 ? (int) (x >> 16) & 0xff : "the cabinet of FCI "[i % 19], f);
	}
	fclose(f);
}

static void t_fci(void)
{
	ERF erf;
	CCAB cc;
	HFCI h;
	char src[MAX_PATH];
	static const struct { const char* name; int size, kind; TCOMP comp; } files[] = {
		{ "ALPHA.TXT", 100000, 0, tcompTYPE_MSZIP }, { "RANDOM.BIN", 70000, 1, tcompTYPE_MSZIP },
		{ "EMPTY.TXT", 0, 0, tcompTYPE_MSZIP }, { "TEXT.TXT", 5000, 2, tcompTYPE_NONE },
		{ "LZX.TXT", 40000, 2, tcompTYPE_LZX | tcompLZX_WINDOW_LO }, { NULL, 0, 0, 0 } };
	int i;
	memset(&cc, 0, sizeof(cc));
	cc.cb = 0x7fffffff;
	cc.cbFolderThresh = 0x7fffffff;
	cc.setID = 4321;
	cc.iCab = 1;
	cc.iDisk = 1;
	strcpy(cc.szCab, "FCI1.CAB");
	strcpy(cc.szDisk, "DISK1");
	strcpy(cc.szCabPath, dir);
	memset(&erf, 0x55, sizeof(erf));
	h = FCICreate(&erf, fci_placed, fci_alloc, fci_free, fci_open, fci_read, fci_write, fci_close, fci_seek,
			fci_delete, fci_temp, &cc, NULL);
	P("FCICreate %s erf %d %d %d", h ? "ok" : "NULL", erf.erfOper, erf.erfType, erf.fError);
	if (!h)
		return;
	for (i = 0 ; files[i].name ; i++)
	{
		BOOL r;
		make_file(files[i].name, files[i].size, files[i].kind);
		sprintf(src, "%s%s", dir, files[i].name);
		r = FCIAddFile(h, src, (char*) files[i].name, i == 3, fci_next, fci_status, fci_openinfo, files[i].comp);
		P(" FCIAddFile %s = %d erf %d %d %d", files[i].name, r, erf.erfOper, erf.erfType, erf.fError);
		stflush("FCIAddFile");
		if (i == 1)
		{
			r = FCIFlushFolder(h, fci_next, fci_status);
			P(" FCIFlushFolder = %d erf %d %d", r, erf.erfOper, erf.fError);
			stflush("FCIFlushFolder");
		}
		if (i == 2)
		{
			r = FCIFlushCabinet(h, TRUE, fci_next, fci_status);
			P(" FCIFlushCabinet(next) = %d erf %d %d", r, erf.erfOper, erf.fError);
			stflush("FCIFlushCabinet");
		}
	}
	{
		BOOL r;
		memset(&erf, 0x55, sizeof(erf));
		sprintf(src, "%sNOSUCH.TXT", dir);
		r = FCIAddFile(h, src, "NOSUCH.TXT", FALSE, fci_next, fci_status, fci_openinfo, tcompTYPE_MSZIP);
		P(" FCIAddFile missing = %d erf %d %d %d", r, erf.erfOper, erf.erfType, erf.fError);
		stflush("FCIAddFile");
		memset(&erf, 0x55, sizeof(erf));
		sprintf(src, "%sTEXT.TXT", dir);
		r = FCIAddFile(h, src, "BAD.TXT", FALSE, fci_next, fci_status, fci_openinfo, 0x000F);
		P(" FCIAddFile type 0x0F = %d erf %d %d %d", r, erf.erfOper, erf.erfType, erf.fError);
		stflush("FCIAddFile");
		memset(&erf, 0x55, sizeof(erf));
		r = FCIFlushCabinet(h, FALSE, fci_next, fci_status);
		P(" FCIFlushCabinet = %d erf %d %d %d", r, erf.erfOper, erf.erfType, erf.fError);
		stflush("FCIFlushCabinet");
		r = FCIFlushCabinet(h, FALSE, fci_next, fci_status);
		P(" FCIFlushCabinet again (nothing added) = %d erf %d %d %d", r, erf.erfOper, erf.erfType, erf.fError);
		stflush("FCIFlushCabinet");
	}
	P(" FCIDestroy = %d", FCIDestroy(h));
	/* numbering: a set started at iCab 5, three cabinets, the last one empty-flushed */
	memset(&erf, 0x55, sizeof(erf));
	cc.iCab = 5;
	cc.iDisk = 7;
	strcpy(cc.szCab, "FCI5.CAB");
	strcpy(cc.szDisk, "DISK7");
	h = FCICreate(&erf, fci_placed, fci_alloc, fci_free, fci_open, fci_read, fci_write, fci_close, fci_seek,
			fci_delete, fci_temp, &cc, NULL);
	for (i = 0 ; i < 3 ; i++)
	{
		BOOL r;
		sprintf(src, "%sTEXT.TXT", dir);
		r = FCIAddFile(h, src, "T.TXT", FALSE, fci_next, fci_status, fci_openinfo, tcompTYPE_MSZIP);
		P(" set 5: FCIAddFile = %d", r);
		r = FCIFlushCabinet(h, i < 2, fci_next, fci_status);
		P(" set 5: FCIFlushCabinet(%d) = %d", i < 2, r);
		stflush("set 5");
	}
	FCIDestroy(h);
	/* numbering after failing adds; bad compression types */
	{
		static const struct { const char* cab; TCOMP bad; } t[] = { { "FCIA", 0 }, { "FCIB", 4 }, { "FCIC", 0x0E },
				{ "FCID", 0x0F }, { "FCIE", 0x1003 }, { NULL, 0 } };
		/* (not 0x0E03 or 0x0013: an LZX window outside 15..21 fails with FCIERR_MCI_FAIL and 98's next FCI call
		   crashes) */
		int j;
		for (j = 0 ; t[j].cab ; j++)
		{
			BOOL r;
			int k;
			cc.iCab = 1;
			cc.iDisk = 1;
			fci_prefix = t[j].cab;
			sprintf(cc.szCab, "%s1.CAB", t[j].cab);
			h = FCICreate(&erf, fci_placed, fci_alloc, fci_free, fci_open, fci_read, fci_write, fci_close, fci_seek,
					fci_delete, fci_temp, &cc, NULL);
			sprintf(src, "%sTEXT.TXT", dir);
			FCIAddFile(h, src, "T.TXT", FALSE, fci_next, fci_status, fci_openinfo, tcompTYPE_MSZIP);
			FCIFlushCabinet(h, TRUE, fci_next, fci_status);
			memset(&erf, 0x55, sizeof(erf));
			if (t[j].bad)
				r = FCIAddFile(h, src, "BAD.TXT", FALSE, fci_next, fci_status, fci_openinfo, t[j].bad);
			else
			{
				sprintf(src, "%sNOSUCH.TXT", dir);
				r = FCIAddFile(h, src, "BAD.TXT", FALSE, fci_next, fci_status, fci_openinfo, tcompTYPE_MSZIP);
			}
			P(" %s: failing FCIAddFile type %x = %d erf %d %d %d", t[j].cab, t[j].bad, r, erf.erfOper, erf.erfType, erf.fError);
			sprintf(src, "%sTEXT.TXT", dir);
			memset(&erf, 0x55, sizeof(erf));
			r = FCIAddFile(h, src, "T2.TXT", FALSE, fci_next, fci_status, fci_openinfo, tcompTYPE_NONE);
			P(" %s: FCIAddFile after = %d erf %d %d %d", t[j].cab, r, erf.erfOper, erf.erfType, erf.fError);
			memset(&erf, 0x55, sizeof(erf));
			r = FCIFlushCabinet(h, FALSE, fci_next, fci_status);
			P(" %s: FCIFlushCabinet = %d erf %d %d %d", t[j].cab, r, erf.erfOper, erf.erfType, erf.fError);
			stflush(t[j].cab);
			FCIDestroy(h);
			for (k = 1 ; k <= 3 ; k++)
			{
				FDICABINETINFO ci;
				char path[MAX_PATH];
				int fh;
				ERF e3;
				HFDI d = FDICreate(m_alloc, m_free, f_open, f_read, f_write, f_close, f_seek, cpuUNKNOWN, &e3);
				sprintf(path, "%s%s%d.CAB", dir, t[j].cab, k);
				fh = _open(path, _O_BINARY | _O_RDONLY);
				if (fh != -1)
				{
					memset(&ci, 0, sizeof(ci));
					FDIIsCabinet(d, fh, &ci);
					P("  %s%d.CAB: folders %u files %u set %u #%u prev %d next %d", t[j].cab, k, ci.cFolders, ci.cFiles,
							ci.setID, ci.iCabinet, ci.hasprev, ci.hasnext);
					_close(fh);
				}
				FDIDestroy(d);
			}
		}
	}
	P(" status calls: files>0 %d folders>0 %d cabinets %d", nstatus[0] > 0, nstatus[1] > 0, nstatus[2]);
	for (i = 0 ; files[i].name ; i++)
	{
		long size;
		unsigned crc;
		sprintf(src, "%s%s", dir, files[i].name);
		crc = crc_file(src, &size);
		P(" source %s size %ld crc %08x", files[i].name, size, crc);
	}
	{
		ERF e2;
		HFDI d = FDICreate(m_alloc, m_free, f_open, f_read, f_write, f_close, f_seek, cpuUNKNOWN, &e2);
		P("FCI cabinets extracted again:");
		memset(&e2, 0x55, sizeof(e2));
		copy_set(d, &e2, "FCI1.CAB");
		copy_set(d, &e2, "FCI5.CAB");
		FDIDestroy(d);
	}
}

int main(void)
{
	char* p;
	unsigned i, k, c;
	HMODULE m;
	for (i = 0 ; i < 256 ; i++)
	{
		for (c = i, k = 0 ; k < 8 ; k++)
			c = c & 1 ? 0xedb88320 ^ (c >> 1) : c >> 1;
		crc_tab[i] = c;
	}
	GetModuleFileNameA(NULL, dir, sizeof(dir));
	p = strrchr(dir, '\\');
	p[1] = 0;
	sprintf(outdir, "%sOUT\\", dir);
	CreateDirectoryA(outdir, NULL);
	{
		char log[MAX_PATH];
		sprintf(log, "%sk98cab.log", dir);
		g = fopen(log, "w");
	}
	m = GetModuleHandleA("CABINET.DLL");
	P("k98cab: CABINET.DLL %s", m ? "loaded" : "NOT loaded");
	{
		typedef struct { DWORD cbSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformID; } DVI;
		HRESULT (WINAPI* dgv)(DVI*) = (void*) GetProcAddress(m, "DllGetVersion");
		DWORD (WINAPI* gdv)(void) = (void*) GetProcAddress(m, "GetDllVersion");
		DVI v;
		static const char* exports[] = { "Extract", "DeleteExtractedFiles", "FDITruncateCabinet", "FCIAddFile", NULL };
		if (dgv)
		{
			HRESULT r;
			memset(&v, 0x55, sizeof(v));
			v.cbSize = sizeof(v);
			r = dgv(&v);
			(void) r;
		}
		else
			P("DllGetVersion missing");
		if (dgv)
		{
			unsigned char b[64];
			HRESULT r;
			int k;
			char line[256] = "";
			memset(b, 0x55, sizeof(b));
			*(DWORD*) b = 20;
			r = dgv((DVI*) b);
			for (k = 0 ; k < 32 ; k++)
				sprintf(line + strlen(line), "%02x", b[k]);
			P("DllGetVersion bytes after (SUCCEEDED %d): %s", SUCCEEDED(r), line);
			memset(b, 0x55, sizeof(b));
			*(DWORD*) b = 8;
			r = dgv((DVI*) b);
			line[0] = 0;
			for (k = 0 ; k < 32 ; k++)
				sprintf(line + strlen(line), "%02x", b[k]);
			P("DllGetVersion(cbSize 8) bytes after (SUCCEEDED %d): %s", SUCCEEDED(r), line);
			memset(b, 0x55, sizeof(b));
			*(DWORD*) b = 0;
			r = dgv((DVI*) b);
			line[0] = 0;
			for (k = 0 ; k < 32 ; k++)
				sprintf(line + strlen(line), "%02x", b[k]);
			P("DllGetVersion(cbSize 0) bytes after (SUCCEEDED %d): %s", SUCCEEDED(r), line);
		}
		if (gdv)
		{
			DWORD r = gdv();
			MEMORY_BASIC_INFORMATION mbi;
			P("GetDllVersion = %08lx (module %08lx)", r, (DWORD) m);
			if (VirtualQuery((void*) r, &mbi, sizeof(mbi)) && mbi.State == MEM_COMMIT && !IsBadStringPtrA((char*) r, 64))
				P("GetDllVersion string '%.64s'", (char*) r);
		}
		for (i = 0 ; exports[i] ; i++)
			P("export %s %s", exports[i], GetProcAddress(m, exports[i]) ? "present" : "missing");
	}
	t_fdi();
	t_fci();
	P("k98cab: done");
	fclose(g);
	return 0;
}
