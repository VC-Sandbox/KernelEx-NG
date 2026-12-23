/* stgex.c - probe: StgOpenStorageEx / StgOpenStorage with the modes a file checker uses, on every file named on the command line */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
typedef struct { USHORT v, r; ULONG sec; const WCHAR *t; } OPT;
typedef HRESULT (WINAPI *EX)(const WCHAR *, DWORD, DWORD, DWORD, void *, void *, REFIID, void **);
int main(int c, char **v)
{
    static const DWORD m[] = { 0x40000, 0x40010, 0x40020, 0x40040, 0x20, 0x10, 0x10020, 0x10040, 0x50000 };
    EX ex = (EX)GetProcAddress(GetModuleHandleA("ole32.dll"), "StgOpenStorageEx"); FILE *o; int i, a, k;
    CoInitialize(NULL); o = fopen("C:\\STGEX.TXT", "w");
    for (a = 1; a < c; a++) {
        WCHAR w[260]; MultiByteToWideChar(0, 0, v[a], -1, w, 260);
        fprintf(o, "%s StgIsStorageFile %08lx\n", v[a], StgIsStorageFile(w));
        for (i = 0; i < 9; i++) {
            fprintf(o, "  mode %05lx:", m[i]);
            for (k = 0; k < 5; k++) {      /* 0 docfile+opt v1 s0, 1 docfile no opt, 2 any, 3 storage(0), 4 StgOpenStorage */
                OPT op = { 1, 0, 0, NULL }; IStorage *s = NULL; HRESULT h;
                if (k == 4) h = StgOpenStorage(w, NULL, m[i], NULL, 0, &s);
                else h = ex(w, m[i], k == 2 ? 4 : k == 3 ? 0 : 5, 0, k ? NULL : &op, NULL, &IID_IStorage, (void **)&s);
                fprintf(o, " %08lx", h); if (s) IStorage_Release(s);
            }
            fprintf(o, "\n");
        }
    }
    fclose(o); return 0;
}
