/* stgex.c - probe: StgCreateStorageEx / StgOpenStorageEx with the formats and options XP programs use (Publisher 2010's scratch
 * file: no name, STGFMT_DOCFILE, STGOPTIONS version 2, 512-byte sectors). Subsystem 5.1. STGEX.EXE > out */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <ole2.h>
#include <stdio.h>
typedef struct { USHORT ver, res; ULONG sector; const WCHAR *tmpl; } OPT;
typedef HRESULT (WINAPI *T)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, REFIID, void **);
DEFINE_GUID(IID_ps, 0x0000013A, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46);
int main(void)
{
    HMODULE o = LoadLibraryA("OLE32.DLL"); T cr = (T)GetProcAddress(o, "StgCreateStorageEx"), op = (T)GetProcAddress(o, "StgOpenStorageEx");
    static const DWORD fmt[] = { 0, 1, 3, 4, 5 }; int i, v, nm, q; WCHAR path[MAX_PATH]; IStorage *s; HRESULT r;
    setvbuf(stdout, 0, _IONBF, 0); CoInitialize(NULL); printf("create %p open %p\n", (void *)cr, (void *)op); if (!cr || !op) return 1;
    GetTempPathW(MAX_PATH, path); lstrcatW(path, L"STGEX.TMP");
    for (i = 0; i < 5; i++) for (nm = 0; nm < 2; nm++) for (v = 0; v < 4; v++) for (q = 0; q < 2; q++) {
        OPT t = { (USHORT)(v == 3 ? 1 : v), 0, 512, NULL }; s = NULL; if (nm) DeleteFileW(path); if (v == 3) t.sector = 4096;
        r = cr(nm ? path : NULL, 0x12 | (nm ? 0x1000 : 0x04000000), fmt[i], 0, v ? &t : NULL, NULL, q ? &IID_ps : &IID_IStorage, (void **)&s);
        printf("create fmt %lu name %d options %d sector %lu iid %s: %08lx %s\n", fmt[i], nm, v ? t.ver : 0, v ? t.sector : 0, q ? "props" : "storage", r, s ? "ok" : "-");
        if (s && !q) { IStream *m = NULL; HRESULT a = IStorage_CreateStream(s, L"x", 0x12, 0, 0, &m); if (m) IStream_Release(m); printf("  stream %08lx commit %08lx\n", a, IStorage_Commit(s, 0)); }
        if (s) IUnknown_Release((IUnknown *)s);
        if (nm && r == S_OK) { s = NULL; r = op(path, 0x10, fmt[i], 0, v && v < 3 ? &t : NULL, NULL, q ? &IID_ps : &IID_IStorage, (void **)&s); printf("  open: %08lx\n", r); if (s) IUnknown_Release((IUnknown *)s); }
    }
    DeleteFileW(path); puts("done"); return 0;
}
