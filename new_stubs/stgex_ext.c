/*
 * stgex_ext.c - StgCreateStorageEx and StgOpenStorageEx (Windows 2000; build NEXT).
 *
 * Windows 98's OLE32 exports both and answers STG_E_UNIMPLEMENTEDFUNCTION to everything (probes/stgex.c). Publisher 2010 makes the
 * scratch file of a new publication with StgCreateStorageEx(no name, STGFMT_DOCFILE), does not look at the error and crashes at the next
 * click (MSPUB+106108). A compound file is what StgCreateDocfile / StgOpenStorage make; the interface asked for (IStorage or
 * IPropertySetStorage) is taken from it. STGFMT_FILE (property sets of a plain file) needs NTFS and stays unimplemented.
 * Sectors: Windows 98 has 512 bytes only; a program that asks for 4096 gets a file with 512, which every Windows reads.
 */
#include "kexnt_common.h"
#include <objbase.h>

void kex_trace(const char *what, DWORD a, DWORD b, DWORD c, DWORD d);

typedef struct { USHORT version, reserved; ULONG sector; const WCHAR *template_file; } STGOPT;
#define FMT_STORAGE 0
#define FMT_FILE    3
#define FMT_ANY     4
#define FMT_DOCFILE 5
static const IID iid_storage = { 0x0000000B, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const IID iid_propset = { 0x0000013A, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static BOOL same(REFIID a, const IID *b) { return !memcmp(a, b, sizeof(IID)); }

static HRESULT check(DWORD fmt, const STGOPT *opt, REFIID iid, void **out)
{
    if (!out || !iid) return STG_E_INVALIDPOINTER;
    *out = NULL;
    if (opt && (!opt->version || (opt->sector != 0 && opt->sector != 512 && opt->sector != 4096))) return STG_E_INVALIDPARAMETER;
    if (fmt == FMT_FILE) return STG_E_UNIMPLEMENTEDFUNCTION;
    return S_OK;
}
static HRESULT give(HRESULT r, IStorage *s, REFIID iid, void **out)
{
    typedef HRESULT (WINAPI *T_PSS)(IStorage *, DWORD, void **);
    if (FAILED(r)) return r;
    if (same(iid, &iid_storage)) { *out = s; return r; }
    if (FAILED(s->lpVtbl->QueryInterface(s, iid, out)) && same(iid, &iid_propset)) {
        T_PSS f = (T_PSS)(void *)kex_sysproc("OLE32.DLL", "StgCreatePropSetStg"); HRESULT e = f ? f(s, 0, out) : E_NOINTERFACE;
        if (FAILED(e)) { *out = NULL; r = e; }
    } else if (!*out) r = E_NOINTERFACE;
    s->lpVtbl->Release(s);
    return r;
}
HRESULT KEXAPI kex_StgCreateStorageEx(const WCHAR *name, DWORD mode, DWORD fmt, DWORD attrs, STGOPT *opt, void *sd, REFIID iid, void **out)
{
    typedef HRESULT (WINAPI *T)(const WCHAR *, DWORD, DWORD, IStorage **);
    T f = (T)(void *)kex_sysproc("OLE32.DLL", "StgCreateDocfile"); IStorage *s = NULL; HRESULT r = check(fmt, opt, iid, out);
    (void)attrs; (void)sd;
    if (r == S_OK && fmt != FMT_STORAGE && fmt != FMT_DOCFILE) r = STG_E_INVALIDPARAMETER;
    if (r == S_OK) { r = f ? f(name, mode, 0, &s) : E_NOTIMPL; r = give(r, s, iid, out); }
    kex_trace("StgCreateStorageEx mode/format/sector/result", mode, fmt, opt && r != STG_E_INVALIDPOINTER ? opt->sector : 0, (DWORD)r);
    return r;
}
HRESULT KEXAPI kex_StgOpenStorageEx(const WCHAR *name, DWORD mode, DWORD fmt, DWORD attrs, STGOPT *opt, void *sd, REFIID iid, void **out)
{
    typedef HRESULT (WINAPI *T)(const WCHAR *, IStorage *, DWORD, void *, DWORD, IStorage **);
    T f = (T)(void *)kex_sysproc("OLE32.DLL", "StgOpenStorage"); IStorage *s = NULL; HRESULT r = check(fmt, opt, iid, out);
    (void)attrs; (void)sd;
    if (r == S_OK && fmt != FMT_STORAGE && fmt != FMT_DOCFILE && fmt != FMT_ANY) r = STG_E_INVALIDPARAMETER;
    if (r == S_OK) { r = f ? f(name, NULL, mode, NULL, 0, &s) : E_NOTIMPL; r = give(r, s, iid, out); }
    kex_trace("StgOpenStorageEx mode/format/result", mode, fmt, 0, (DWORD)r);
    return r;
}
