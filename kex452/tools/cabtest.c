/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  Build-machine check of the CABINET.DLL decompression (fdi.c, mszip.c, lzx.c): cabtest OUTDIR CAB... extracts
 *  each cabinet (and the rest of its set) with the FDI interface and prints every file with its size;
 *  cabtest -c CAB COMP RESERVE FILE... makes a cabinet with the FCI interface (COMP 0 none, 1 MSZIP; a new folder
 *  every 4 files; RESERVE bytes reserved in each structure).
 *  cc -O2 -Iaux95/cabinet -o cabtest tools/cabtest.c aux95/cabinet/{fdi,fci,mszip,lzx}.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include "k95fdi.h"

static char outdir[512], next_cab[256], cabdir[512];
static int nfiles, nerr;

static void* m_alloc(ULONG n) { return malloc(n); }
static void m_free(void* p) { free(p); }
static INT_PTR f_open(char* name, int oflag, int pmode)
{
	int fl = (oflag & 3) == 0 ? O_RDONLY : (oflag & 3) == 1 ? O_WRONLY : O_RDWR;
	if (oflag & 0x100) fl |= O_CREAT;
	if (oflag & 0x200) fl |= O_TRUNC;
	return open(name, fl, 0644);
}
static UINT f_read(INT_PTR h, void* p, UINT n) { return (UINT) read((int) h, p, n); }
static UINT f_write(INT_PTR h, void* p, UINT n) { return (UINT) write((int) h, p, n); }
static int f_close(INT_PTR h) { return close((int) h); }
static long f_seek(INT_PTR h, long d, int t) { return (long) lseek((int) h, d, t); }

static INT_PTR note(int type, k95_FDINOTIFICATION* n)
{
	char path[1024], *p;
	switch (type)
	{
	case fdintCABINET_INFO:
		if (!next_cab[0])
			strcpy(next_cab, n->psz1[0] ? n->psz1 : "-");   /* the cabinet FDICopy was started on */
		printf("# cabinet set %u #%u next '%s'\n", n->setID, n->iCabinet, n->psz1);
		return 0;
	case fdintPARTIAL_FILE:
		printf("# partial %s\n", n->psz1);
		return 0;
	case fdintCOPY_FILE:
		snprintf(path, sizeof(path), "%s/%s", outdir, n->psz1);
		for (p = path + strlen(outdir) + 1 ; *p ; p++)
			if (*p == '\\')
			{
				*p = 0;
				mkdir(path, 0755);
				*p = '/';
			}
		return f_open(path, 0x301 | 0x8000, 0);
	case fdintCLOSE_FILE_INFO:
		printf("%s %ld\n", n->psz1, (long) lseek((int) n->hf, 0, SEEK_CUR));
		close((int) n->hf);
		nfiles++;
		return 1;
	case fdintNEXT_CABINET:
		printf("# next cabinet %s (fdie %d)\n", n->psz1, n->fdie);
		return n->fdie ? -1 : 0;
	}
	return 0;
}

static INT_PTR c_open(char* name, int oflag, int pmode, int* err, void* pv) { return f_open(name, oflag, pmode); }
static UINT c_read(INT_PTR h, void* p, UINT n, int* err, void* pv) { return f_read(h, p, n); }
static UINT c_write(INT_PTR h, void* p, UINT n, int* err, void* pv) { return f_write(h, p, n); }
static int c_close(INT_PTR h, int* err, void* pv) { return f_close(h); }
static long c_seek(INT_PTR h, long d, int t, int* err, void* pv) { return f_seek(h, d, t); }
static int c_delete(char* name, int* err, void* pv) { return unlink(name); }
static BOOL c_temp(char* name, int cb, void* pv) { static int n; snprintf(name, cb, "/tmp/claude-1000/fcitmp%d", n++); unlink(name); return 1; }
static int c_placed(k95_CCAB* cc, char* name, long cb, BOOL cont, void* pv) { printf("placed %s %ld in %s\n", name, cb, cc->szCab); return 0; }
static long c_status(UINT t, ULONG a, ULONG b, void* pv) { if (t == statusCabinet) printf("cabinet %lu\n", a); return 0; }
static INT_PTR c_openinfo(char* name, USHORT* d, USHORT* t, USHORT* a, int* err, void* pv)
{
	*d = 0x2d86; *t = 0x6000; *a = 0x20;
	return f_open(name, 0, 0);
}

static int make(int argc, char** argv)
{
	k95_ERF erf;
	k95_CCAB cc;
	HFCI h;
	int i, comp = atoi(argv[3]);
	memset(&cc, 0, sizeof(cc));
	cc.cbReserveCFHeader = cc.cbReserveCFFolder = cc.cbReserveCFData = atoi(argv[4]);
	cc.setID = 1234;
	strcpy(cc.szCab, argv[2]);
	h = k95_FCICreate(&erf, c_placed, m_alloc, m_free, c_open, c_read, c_write, c_close, c_seek, c_delete, c_temp, &cc, NULL);
	if (!h)
		return printf("FCICreate %d\n", erf.erfOper), 1;
	for (i = 5 ; i < argc ; i++)
	{
		char* base = strrchr(argv[i], '/');
		if (!k95_FCIAddFile(h, argv[i], base ? base + 1 : argv[i], 0, NULL, c_status, c_openinfo, (USHORT) comp))
			return printf("FCIAddFile %s %d\n", argv[i], erf.erfOper), 1;
		if ((i - 4) % 4 == 0 && !k95_FCIFlushFolder(h, NULL, c_status))
			return printf("FCIFlushFolder %d\n", erf.erfOper), 1;
	}
	if (!k95_FCIFlushCabinet(h, 0, NULL, c_status))
		return printf("FCIFlushCabinet %d\n", erf.erfOper), 1;
	k95_FCIDestroy(h);
	return 0;
}

int main(int argc, char** argv)
{
	k95_ERF erf;
	HFDI h = k95_FDICreate(m_alloc, m_free, f_open, f_read, f_write, f_close, f_seek, 0, &erf);
	int i;
	if (!strcmp(argv[1], "-c"))
		return make(argc, argv);
	strcpy(outdir, argv[1]);
	for (i = 2 ; i < argc ; i++)
	{
		char name[256], *slash = strrchr(argv[i], '/');
		strcpy(cabdir, argv[i]);
		cabdir[slash ? slash - argv[i] + 1 : 0] = 0;
		strcpy(name, slash ? slash + 1 : argv[i]);
		for (;;)
		{
			next_cab[0] = 0;
			if (!k95_FDICopy(h, name, cabdir, 0, note, NULL, NULL))
			{
				printf("# FDICopy %s failed: %d\n", name, erf.erfOper);
				nerr++;
				break;
			}
			if (!strcmp(next_cab, "-"))
				break;
			strcpy(name, next_cab);
		}
	}
	k95_FDIDestroy(h);
	printf("# %d files, %d errors\n", nfiles, nerr);
	return nerr != 0;
}
