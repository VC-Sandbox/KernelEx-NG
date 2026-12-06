/*
 *  KernelEx - Windows 95 port (GPL v2)
 *
 *  FCI (file compression interface) of CABINET.DLL for Windows 95, from the cabinet file format description and
 *  the documented FCI interface. Files are compressed into folders (blocks of 32 KB, in a temporary file the
 *  caller names through pfnfcigtf) and FCIFlushCabinet writes the cabinet: CFHEADER, CFFOLDERs, CFFILEs, CFDATA.
 *  Compression: none, or MSZIP; requests for LZX or Quantum are written as MSZIP (a valid cabinet every reader
 *  takes, only less compressed). A cabinet is never split: everything added before FCIFlushCabinet goes into one
 *  cabinet whatever pccab->cb says; FCIFlushCabinet(TRUE) links it to the next cabinet of the set by name.
 *  As Windows 98 SE's CABINET.DLL (5.00) was measured to do (verify/k98cab.c): files are reported placed when
 *  their folder is flushed; FCIFlushCabinet(TRUE) asks for the next cabinet first; every FCIFlushCabinet writes
 *  a cabinet (an empty one when nothing was added) numbered by the cabinets this context wrote before; the ERF
 *  is written on failures only; compression type 0x000F (tcompBAD) fails with FCIERR_READ_SRC, other unknown
 *  types with FCIERR_BAD_COMPR_TYPE and an LZX window outside 15..21 with FCIERR_MCI_FAIL, both leaving the
 *  context failing.
 */
#include "k95fdi.h"

#define O_RDWR_BIN_NEW (0x0002 | 0x8000 | 0x0100 | 0x0400)    /* _O_RDWR | _O_BINARY | _O_CREAT | _O_EXCL */
#define O_RDWR_BIN_TRUNC (0x0002 | 0x8000 | 0x0100 | 0x0200)  /* _O_RDWR | _O_BINARY | _O_CREAT | _O_TRUNC */
#define S_RW (0x0100 | 0x0080)                                /* _S_IREAD | _S_IWRITE */

typedef struct { char* name; u32 size, uoff; u16 folder, date, time, attr; } fci_file;
typedef struct { u32 data_off; u16 blocks, comp; } fci_folder;

typedef struct
{
	k95_ERF* erf;
	PFNFCIFILEPLACED placed_cb;
	PFNALLOC alloc;
	PFNFREE release;
	PFNFCIOPEN open;
	PFNFCIREAD read, write;
	PFNFCICLOSE close;
	PFNFCISEEK seek;
	PFNFCIDELETE del;
	PFNFCIGETTEMPFILE gettemp;
	void* pv;
	k95_CCAB ccab;
	int has_prev, ncabs, broken;
	unsigned placed;                /* files reported placed */
	char prev_cab[256], prev_disk[256];
	/* the data of the cabinet's folders */
	char tmpname[260];
	INT_PTR tmp;
	u32 data_size;
	fci_folder* folders;
	unsigned nfolders, cap_folders;
	fci_file* files;
	unsigned nfiles, cap_files;
	/* the folder being filled */
	int active;
	u16 comp, tcomp;                /* written (0 none, 1 MSZIP) and asked for (a new folder when it changes) */
	u32 fold_uoff, fold_start;
	u16 fold_blocks;
	u8* block;                      /* 32 KB of uncompressed data */
	unsigned fill;
	u8* packed;                     /* a compressed block (+ room) */
	void* work;
} fci_ctx;

static void fci_err(fci_ctx* c, int code, int type)
{
	if (c->erf)
	{
		c->erf->erfOper = code;
		c->erf->erfType = type;
		c->erf->fError = 1;
	}
}

static void put16(u8* p, unsigned v) { p[0] = (u8) v; p[1] = (u8) (v >> 8); }
static void put32(u8* p, u32 v) { put16(p, v & 0xffff); put16(p + 2, v >> 16); }

u32 k95_cab_checksum(const u8* p, unsigned n, u32 seed)
{
	u32 sum = seed, ul = 0;
	unsigned i;
	for (i = 0 ; i + 4 <= n ; i += 4)
		sum ^= p[i] | (p[i + 1] << 8) | (p[i + 2] << 16) | ((u32) p[i + 3] << 24);
	switch (n & 3)
	{
	case 3: ul |= (u32) p[i++] << 16;   /* fall through */
	case 2: ul |= (u32) p[i++] << 8;    /* fall through */
	case 1: ul |= p[i];
	}
	return sum ^ ul;
}

HFCI k95_FCICreate(k95_ERF* perf, PFNFCIFILEPLACED pfnfcifp, PFNALLOC pfna, PFNFREE pfnf, PFNFCIOPEN pfnopen,
		PFNFCIREAD pfnread, PFNFCIREAD pfnwrite, PFNFCICLOSE pfnclose, PFNFCISEEK pfnseek, PFNFCIDELETE pfndelete,
		PFNFCIGETTEMPFILE pfnfcigtf, k95_CCAB* pccab, void* pv)
{
	fci_ctx* c;
	if (!perf)
		return NULL;
	if (!pfnfcifp || !pfna || !pfnf || !pfnopen || !pfnread || !pfnwrite || !pfnclose || !pfnseek || !pfndelete
			|| !pfnfcigtf || !pccab)
	{
		perf->erfOper = FCIERR_NONE;
		perf->erfType = 0;
		perf->fError = 1;
		return NULL;
	}
	c = (fci_ctx*) pfna(sizeof(fci_ctx));
	if (!c)
	{
		perf->erfOper = FCIERR_ALLOC_FAIL;
		perf->fError = 1;
		return NULL;
	}
	memset(c, 0, sizeof(*c));
	c->erf = perf;
	c->placed_cb = pfnfcifp;
	c->alloc = pfna;
	c->release = pfnf;
	c->open = pfnopen;
	c->read = pfnread;
	c->write = pfnwrite;
	c->close = pfnclose;
	c->seek = pfnseek;
	c->del = pfndelete;
	c->gettemp = pfnfcigtf;
	c->pv = pv;
	c->ccab = *pccab;
	c->tmp = -1;
	c->block = (u8*) pfna(32768);
	c->packed = (u8*) pfna(32768 + 64);
	c->work = pfna(MSZIP_WORK_SIZE);
	if (!c->block || !c->packed || !c->work)
	{
		if (c->block) pfnf(c->block);
		if (c->packed) pfnf(c->packed);
		if (c->work) pfnf(c->work);
		pfnf(c);
		perf->erfOper = FCIERR_ALLOC_FAIL;
		perf->fError = 1;
		return NULL;
	}
	return (HFCI) c;
}

static void drop_temp(fci_ctx* c)
{
	int err;
	if (c->tmp != -1)
	{
		c->close(c->tmp, &err, c->pv);
		c->del(c->tmpname, &err, c->pv);
		c->tmp = -1;
	}
	c->data_size = 0;
}

static void drop_lists(fci_ctx* c)
{
	unsigned i;
	for (i = 0 ; i < c->nfiles ; i++)
		c->release(c->files[i].name);
	c->nfiles = 0;
	c->nfolders = 0;
	c->placed = 0;
}

BOOL k95_FCIDestroy(HFCI hfci)
{
	fci_ctx* c = (fci_ctx*) hfci;
	if (!c)
		return 0;
	drop_temp(c);
	drop_lists(c);
	if (c->files) c->release(c->files);
	if (c->folders) c->release(c->folders);
	c->release(c->block);
	c->release(c->packed);
	c->release(c->work);
	c->release(c);
	return 1;
}

/* room for one more entry of a list */
static int grow(fci_ctx* c, void** list, unsigned n, unsigned* cap, unsigned size)
{
	void* p;
	if (n < *cap)
		return 1;
	p = c->alloc((*cap ? *cap * 2 : 32) * size);
	if (!p)
		return 0;
	if (*list)
	{
		memcpy(p, *list, n * size);
		c->release(*list);
	}
	*list = p;
	*cap = *cap ? *cap * 2 : 32;
	return 1;
}

/* the filled block goes to the temporary file as a CFDATA */
static int emit_block(fci_ctx* c, PFNFCISTATUS status)
{
	u8 hdr[8 + 255];
	unsigned n, res = c->ccab.cbReserveCFData, raw = c->fill;
	int err = 0;
	if (!c->fill)
		return 1;
	if (c->comp == 1)
		n = mszip_compress(c->block, c->fill, c->packed, c->work);
	else
	{
		memcpy(c->packed, c->block, c->fill);
		n = c->fill;
	}
	if (c->tmp == -1)
	{
		if (!c->gettemp(c->tmpname, sizeof(c->tmpname), c->pv)
				|| (c->tmp = c->open(c->tmpname, O_RDWR_BIN_NEW, S_RW, &err, c->pv)) == -1)
		{
			c->tmp = -1;
			fci_err(c, FCIERR_TEMP_FILE, err);
			return 0;
		}
	}
	memset(hdr, 0, sizeof(hdr));
	put16(hdr + 4, n);
	put16(hdr + 6, c->fill);
	put32(hdr, k95_cab_checksum(hdr + 4, 4, k95_cab_checksum(c->packed, n, 0)));
	if (c->write(c->tmp, hdr, 8 + res, &err, c->pv) != 8 + res || c->write(c->tmp, c->packed, n, &err, c->pv) != n)
	{
		fci_err(c, FCIERR_TEMP_FILE, err);
		return 0;
	}
	c->data_size += 8 + res + n;
	c->fold_blocks++;
	c->fill = 0;
	if (status && status(statusFile, n, raw, c->pv) == -1)
	{
		fci_err(c, FCIERR_USER_ABORT, 0);
		return 0;
	}
	return 1;
}

static int flush_folder(fci_ctx* c, PFNFCISTATUS status)
{
	if (!c->active)
		return 1;
	if (!emit_block(c, status))
		return 0;
	if (!grow(c, (void**) &c->folders, c->nfolders, &c->cap_folders, sizeof(fci_folder)))
	{
		fci_err(c, FCIERR_ALLOC_FAIL, 0);
		return 0;
	}
	c->folders[c->nfolders].data_off = c->fold_start;
	c->folders[c->nfolders].blocks = c->fold_blocks;
	c->folders[c->nfolders].comp = c->comp;
	c->nfolders++;
	c->active = 0;
	for ( ; c->placed < c->nfiles ; c->placed++)
		if (c->placed_cb(&c->ccab, c->files[c->placed].name, (long) c->files[c->placed].size, 0, c->pv) == -1)
		{
			fci_err(c, FCIERR_USER_ABORT, 0);
			return 0;
		}
	if (status && status(statusFolder, c->data_size - c->fold_start, c->data_size - c->fold_start, c->pv) == -1)
	{
		fci_err(c, FCIERR_USER_ABORT, 0);
		return 0;
	}
	return 1;
}

BOOL k95_FCIFlushFolder(HFCI hfci, PFNFCIGETNEXTCABINET pfnfcignc, PFNFCISTATUS pfnfcis)
{
	fci_ctx* c = (fci_ctx*) hfci;
	if (!c)
		return 0;
	return flush_folder(c, pfnfcis);
}

BOOL k95_FCIAddFile(HFCI hfci, char* pszSourceFile, char* pszFileName, BOOL fExecute, PFNFCIGETNEXTCABINET pfnfcignc,
		PFNFCISTATUS pfnfcis, PFNFCIGETOPENINFO pfnfcigoi, USHORT typeCompress)
{
	fci_ctx* c = (fci_ctx*) hfci;
	USHORT date = 0, time = 0, attr = 0;
	u16 comp;
	u32 size = 0;
	INT_PTR src;
	int err = 0;
	fci_file* f;
	if (!c)
		return 0;
	if (c->broken)
	{
		fci_err(c, c->broken, 0);
		return 0;
	}
	if (!pszSourceFile || !pszFileName || !pfnfcigoi || strlen(pszFileName) >= 256)
	{
		fci_err(c, FCIERR_NONE, 0);
		return 0;
	}
	if ((typeCompress & 15) == 15)
	{
		fci_err(c, FCIERR_READ_SRC, 0);
		return 0;
	}
	if ((typeCompress & 15) > 3)
	{
		c->broken = FCIERR_BAD_COMPR_TYPE;
		fci_err(c, FCIERR_BAD_COMPR_TYPE, 0);
		return 0;
	}
	if ((typeCompress & 15) == 3 && (((typeCompress >> 8) & 0x1f) < 15 || ((typeCompress >> 8) & 0x1f) > 21))
	{
		/* an LZX window 98's FCI cannot make (it then hangs in the next call; this context just keeps failing) */
		c->broken = FCIERR_MCI_FAIL;
		fci_err(c, FCIERR_MCI_FAIL, 0);
		return 0;
	}
	comp = (typeCompress & 15) ? 1 : 0;
	if (c->active && c->tcomp != typeCompress && !flush_folder(c, pfnfcis))
		return 0;
	src = pfnfcigoi(pszSourceFile, &date, &time, &attr, &err, c->pv);
	if (src == -1)
	{
		fci_err(c, FCIERR_OPEN_SRC, err);
		return 0;
	}
	if (!c->active)
	{
		c->active = 1;
		c->comp = comp;
		c->tcomp = typeCompress;
		c->fold_uoff = 0;
		c->fold_start = c->data_size;
		c->fold_blocks = 0;
		c->fill = 0;
	}
	for (;;)
	{
		UINT got = c->read(src, c->block + c->fill, 32768 - c->fill, &err, c->pv);
		if (got == (UINT) -1)
		{
			c->close(src, &err, c->pv);
			fci_err(c, FCIERR_READ_SRC, err);
			return 0;
		}
		if (!got)
			break;
		c->fill += got;
		size += got;
		if (c->fill == 32768 && !emit_block(c, pfnfcis))
		{
			c->close(src, &err, c->pv);
			return 0;
		}
	}
	c->close(src, &err, c->pv);
	if (!grow(c, (void**) &c->files, c->nfiles, &c->cap_files, sizeof(fci_file)))
	{
		fci_err(c, FCIERR_ALLOC_FAIL, 0);
		return 0;
	}
	f = &c->files[c->nfiles];
	f->name = (char*) c->alloc(strlen(pszFileName) + 1);
	if (!f->name)
	{
		fci_err(c, FCIERR_ALLOC_FAIL, 0);
		return 0;
	}
	strcpy(f->name, pszFileName);
	f->size = size;
	f->uoff = c->fold_uoff;
	f->folder = (u16) c->nfolders;
	f->date = date;
	f->time = time;
	f->attr = (attr & 0x27) | (fExecute ? 0x40 : 0);   /* read-only, hidden, system, archive; _A_EXEC */
	c->nfiles++;
	c->fold_uoff += size;
	if (c->ccab.cbFolderThresh && c->fold_uoff >= c->ccab.cbFolderThresh && !flush_folder(c, pfnfcis))
		return 0;
	return 1;
}

BOOL k95_FCIFlushCabinet(HFCI hfci, BOOL fGetNextCab, PFNFCIGETNEXTCABINET pfnfcignc, PFNFCISTATUS pfnfcis)
{
	fci_ctx* c = (fci_ctx*) hfci;
	k95_CCAB next;
	u8 buf[4096];
	char path[520];
	unsigned i, hdr, folders, files = 0, res = 0;
	u32 total, done;
	INT_PTR out;
	int err = 0, flags = 0;
	long want;
	if (!c)
		return 0;
	if (c->broken)
	{
		fci_err(c, c->broken, 0);
		return 0;
	}
	if (fGetNextCab)
	{
		/* the next cabinet's names first (a copy of this one's CCAB with iCab + 1) */
		if (!pfnfcignc)
		{
			fci_err(c, FCIERR_NONE, 0);
			return 0;
		}
		next = c->ccab;
		next.iCab++;
		if (!pfnfcignc(&next, 36 + c->data_size + c->fill + c->nfiles * 32, c->pv))
		{
			fci_err(c, FCIERR_USER_ABORT, 0);
			return 0;
		}
		flags |= 2;
	}
	if (!flush_folder(c, pfnfcis))
		return 0;
	if (c->ccab.cbReserveCFHeader || c->ccab.cbReserveCFFolder || c->ccab.cbReserveCFData)
	{
		flags |= 4;
		res = 4 + c->ccab.cbReserveCFHeader;
	}
	hdr = 36 + res;
	if (c->has_prev)
	{
		flags |= 1;
		hdr += strlen(c->prev_cab) + 1 + strlen(c->prev_disk) + 1;
	}
	if (flags & 2)
		hdr += strlen(next.szCab) + 1 + strlen(next.szDisk) + 1;
	for (i = 0 ; i < c->nfiles ; i++)
		files += 16 + strlen(c->files[i].name) + 1;
	folders = c->nfolders * (8 + c->ccab.cbReserveCFFolder);
	total = hdr + folders + files + c->data_size;
	if (pfnfcis && (want = pfnfcis(statusCabinet, total, total, c->pv)) == -1)
	{
		fci_err(c, FCIERR_USER_ABORT, 0);
		return 0;
	}
	strcpy(path, c->ccab.szCabPath);
	strcat(path, c->ccab.szCab);
	out = c->open(path, O_RDWR_BIN_TRUNC, S_RW, &err, c->pv);
	if (out == -1)
	{
		fci_err(c, FCIERR_CAB_FILE, err);
		return 0;
	}
	/* CFHEADER */
	memset(buf, 0, sizeof(buf));
	memcpy(buf, "MSCF", 4);
	put32(buf + 8, total);
	put32(buf + 16, hdr + folders);
	buf[24] = 3;
	buf[25] = 1;
	put16(buf + 26, c->nfolders);
	put16(buf + 28, c->nfiles);
	put16(buf + 30, flags);
	put16(buf + 32, c->ccab.setID);
	put16(buf + 34, c->ncabs);          /* cabinets this context wrote before */
	i = 36;
	if (flags & 4)
	{
		unsigned left = c->ccab.cbReserveCFHeader;
		put16(buf + 36, c->ccab.cbReserveCFHeader);
		buf[38] = (u8) c->ccab.cbReserveCFFolder;
		buf[39] = (u8) c->ccab.cbReserveCFData;
		if (c->write(out, buf, 40, &err, c->pv) != 40)
			goto fail;
		memset(buf, 0, sizeof(buf));
		while (left)                           /* the reserved area: zeros */
		{
			unsigned n = left > sizeof(buf) ? sizeof(buf) : left;
			if (c->write(out, buf, n, &err, c->pv) != n)
				goto fail;
			left -= n;
		}
		i = 0;
	}
	if (flags & 1)
	{
		strcpy((char*) buf + i, c->prev_cab);
		i += strlen(c->prev_cab) + 1;
		strcpy((char*) buf + i, c->prev_disk);
		i += strlen(c->prev_disk) + 1;
	}
	if (flags & 2)
	{
		strcpy((char*) buf + i, next.szCab);
		i += strlen(next.szCab) + 1;
		strcpy((char*) buf + i, next.szDisk);
		i += strlen(next.szDisk) + 1;
	}
	if (c->write(out, buf, i, &err, c->pv) != i)
		goto fail;
	/* CFFOLDERs */
	for (i = 0 ; i < c->nfolders ; i++)
	{
		unsigned n = 8 + c->ccab.cbReserveCFFolder;
		memset(buf, 0, n);
		put32(buf, hdr + folders + files + c->folders[i].data_off);
		put16(buf + 4, c->folders[i].blocks);
		put16(buf + 6, c->folders[i].comp);
		if (c->write(out, buf, n, &err, c->pv) != n)
			goto fail;
	}
	/* CFFILEs */
	for (i = 0 ; i < c->nfiles ; i++)
	{
		fci_file* f = &c->files[i];
		unsigned n = strlen(f->name) + 1;
		put32(buf, f->size);
		put32(buf + 4, f->uoff);
		put16(buf + 8, f->folder);
		put16(buf + 10, f->date);
		put16(buf + 12, f->time);
		put16(buf + 14, f->attr);
		memcpy(buf + 16, f->name, n);
		if (c->write(out, buf, 16 + n, &err, c->pv) != 16 + n)
			goto fail;
	}
	/* CFDATA */
	if (c->tmp != -1 && c->seek(c->tmp, 0, 0, &err, c->pv) == -1)
		goto fail;
	for (done = 0 ; done < c->data_size ; )
	{
		UINT n = c->data_size - done > sizeof(buf) ? sizeof(buf) : c->data_size - done;
		if (c->read(c->tmp, buf, n, &err, c->pv) != n || c->write(out, buf, n, &err, c->pv) != n)
			goto fail;
		done += n;
	}
	c->close(out, &err, c->pv);
	drop_temp(c);
	drop_lists(c);
	c->ncabs++;
	if (fGetNextCab)
	{
		c->has_prev = 1;
		strcpy(c->prev_cab, c->ccab.szCab);
		strcpy(c->prev_disk, c->ccab.szDisk);
		c->ccab = next;
	}
	else
		c->has_prev = 0;
	return 1;
fail:
	c->close(out, &err, c->pv);
	fci_err(c, FCIERR_CAB_FILE, err);
	return 0;
}
