/* stgex_ext.c - StgOpenStorageEx and StgCreateStorageEx for modern programs (build NEXT).
 *
 * Windows 98's OLE32 (4.71.2900) exports both, but they only return STG_E_UNIMPLEMENTEDFUNCTION, whatever the file, the mode
 * and the format (probe stgex.c); StgOpenStorage and StgCreateDocfile open and make the same compound files. Office 2010 checks
 * every 97-2003 file before it opens it (Office File Validation: GKWord.dll, GKExcel.dll, GKPowerPoint.dll). The checker opens
 * the file itself with StgOpenStorageEx(STGM_PRIORITY, STGFMT_DOCFILE), could not, and Office reported every such file as
 * damaged: "Word has detected a problem with this file. Opening it may be dangerous." The checker's own error log
 * names the first level, "Docfile", without a single table read.
 *
 * Windows' function runs first; only that refusal is answered here, and only for compound files (STGFMT_STORAGE, STGFMT_DOCFILE,
 * and STGFMT_ANY on a file that is one). Property sets in NTFS streams (STGFMT_FILE) cannot exist here: such requests
 * keep Windows' answer. Windows 98 makes compound files with 512-byte sectors only; a new file asked for with 4096-byte ones gets
 * those (the sector size is a matter of speed and of the largest size, every reader takes both).
 *
 * StgCreateStorageEx refuses STGM_SIMPLE (STG_E_INVALIDFLAG). PowerPoint 2010 asks for it as soon as a presentation is more than very
 * small, and makes a normal file when it is refused. With it no .ppt of 8 slides or with a larger picture could be saved: first 80030001,
 * because Windows 98's simple objects have no Stat and DestroyElement, and with full objects 80CB4002, because PowerPoint makes the
 * stream of a simple file 4096 bytes long at the start and Office's package writer only appends when it stands at the stream's end
 * (all calls of the storage and its streams logged, with 1 and with 8 slides). */
#include "kexnt_common.h"
FARPROC kex_prev_impl(LPCSTR dll, LPCSTR name);   /* gdiguard_ext.c */

#define K_UNIMPL ((HRESULT)0x800300FEL)   /* STG_E_UNIMPLEMENTEDFUNCTION */
#define K_BADPTR ((HRESULT)0x80030009L)   /* STG_E_INVALIDPOINTER */
#define K_BADFLAG ((HRESULT)0x800300FFL)  /* STG_E_INVALIDFLAG */
#define K_SIMPLE 0x08000000UL             /* STGM_SIMPLE */
enum { F_STORAGE = 0, F_FILE = 3, F_ANY = 4, F_DOCFILE = 5 };
typedef struct { USHORT ver, res; ULONG sector; const WCHAR *templ; } K_OPT;      /* STGOPTIONS: templ from version 2 on */

typedef HRESULT (WINAPI *T_EX)(const WCHAR *, DWORD, DWORD, DWORD, K_OPT *, void *, REFIID, void **);
typedef HRESULT (WINAPI *T_OPEN)(const WCHAR *, void *, DWORD, void *, DWORD, void **);
typedef HRESULT (WINAPI *T_MAKE)(const WCHAR *, DWORD, DWORD, void **);
typedef HRESULT (WINAPI *T_QI)(void *, REFIID, void **);
typedef ULONG (WINAPI *T_REL)(void *);

static const IID g_istorage = { 0x0000000B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static BOOL is_istorage(REFIID r) { const DWORD *a = (const DWORD *)r, *b = (const DWORD *)&g_istorage; return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]; }

/* the interface the caller asked for on the storage just opened (IPropertySetStorage is the other documented one) */
static HRESULT hand_out(void *stg, REFIID iid, void **out)
{
    HRESULT r;
    if (is_istorage(iid)) { *out = stg; return S_OK; }
    r = ((T_QI)(*(void ***)stg)[0])(stg, iid, out);
    ((T_REL)(*(void ***)stg)[2])(stg);
    return r;
}
/* only what a compound file of Windows 98 can be; attrs: FILE_FLAG_NO_BUFFERING is a speed hint, allowed with DOCFILE */
static BOOL plain(DWORD fmt, DWORD attrs, const K_OPT *o)
{
    if (attrs && !(fmt == F_DOCFILE && attrs == FILE_FLAG_NO_BUFFERING)) return FALSE;
    return !o || (fmt == F_DOCFILE && o->ver >= 1 && o->ver <= 2 && !o->res);
}

HRESULT KEXAPI kex_StgOpenStorageEx(const WCHAR *name, DWORD mode, DWORD fmt, DWORD attrs, K_OPT *opt, void *res, REFIID iid, void **out)
{
    static T_EX prev; static T_OPEN open; HRESULT r; void *stg = NULL;
    if (!prev) prev = (T_EX)(void *)kex_prev_impl("OLE32.DLL", "StgOpenStorageEx");
    if (prev && (r = prev(name, mode, fmt, attrs, opt, res, iid, out)) != K_UNIMPL) return r;
    if (!open) open = (T_OPEN)(void *)kex_sysproc("OLE32.DLL", "StgOpenStorage");
    if (!open || (fmt != F_STORAGE && fmt != F_DOCFILE && fmt != F_ANY) || res || !plain(fmt, attrs, opt)) return K_UNIMPL;
    if (!out || !iid) return K_BADPTR;
    *out = NULL;
    r = open(name, NULL, mode, NULL, 0, &stg);
    if (r == (HRESULT)0x80030050L /* STG_E_FILEALREADYEXISTS: not a compound file */ && fmt == F_ANY) return K_UNIMPL;
    if (FAILED(r)) return r;
    if (opt) opt->sector = 512;                             /* the only size Windows 98 opens */
    return hand_out(stg, iid, out);
}

HRESULT KEXAPI kex_StgCreateStorageEx(const WCHAR *name, DWORD mode, DWORD fmt, DWORD attrs, K_OPT *opt, void *sd, REFIID iid, void **out)
{
    static T_EX prev; static T_MAKE make; HRESULT r; void *stg = NULL;
    if (!prev) prev = (T_EX)(void *)kex_prev_impl("OLE32.DLL", "StgCreateStorageEx");
    if (prev && (r = prev(name, mode, fmt, attrs, opt, sd, iid, out)) != K_UNIMPL) return r;
    if (mode & K_SIMPLE) return K_BADFLAG;
    if (!make) make = (T_MAKE)(void *)kex_sysproc("OLE32.DLL", "StgCreateDocfile");
    if (!make || (fmt != F_STORAGE && fmt != F_DOCFILE) || !plain(fmt, attrs, opt) || (opt && opt->sector && opt->sector != 512 && opt->sector != 4096)) return K_UNIMPL;
    if (!out || !iid) return K_BADPTR;
    *out = NULL;
    r = make(name, mode, 0, &stg);                          /* sd: Windows 98 has no file security to set */
    return FAILED(r) ? r : hand_out(stg, iid, out);
}
